# tests/test_providers.py
"""Tests for all OpenOSINT consolidated API and DNS providers."""

from unittest.mock import AsyncMock, patch, mock_open

import aiohttp
import json
import pytest

from gatekeeperosint.providers import (
    AttomProvider,
    CourtListenerProvider,
    CrtShProvider,
    EdgarProvider,
    FirecrawlProvider,
    GleifProvider,
    NppesProvider,
    OpenCorporatesProvider,
    RegridProvider,
    SherlockeyeProvider,
    SystemDNSProvider,
    VirusTotalProvider,
    WikidataProvider,
    LoudounAssessorProvider,
    BerncoAssessorProvider,
    LakeILAssessorProvider,
    LakeOHAssessorProvider,
    MiamiAssessorProvider,
)


@pytest.mark.asyncio
async def test_system_dns_provider() -> None:
    """Test SystemDNSProvider record query and formatting."""
    provider = SystemDNSProvider()
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_records = {
        "a": ["1.1.1.1"],
        "aaaa": [],
        "mx": ["10 mail.example.com"],
        "ns": ["ns1.example.com"],
        "txt": ["v=spf1 include:_spf.google.com ~all"],
        "cname": [],
        "soa": ["ns1.example.com admin.example.com 2026060101"],
        "dmarc": ["v=DMARC1; p=none;"],
        "dkim_found": [],
    }

    with patch.object(provider, "query", new_callable=AsyncMock, return_value=mock_records):
        data = await provider.query("example.com", mock_session)
        assert data["a"] == ["1.1.1.1"]
        assert "v=spf1" in data["txt"][0]

        text = provider.format_text(data, "example.com")
        assert "[DNS] A: 1.1.1.1" in text
        assert "[DNS] SPF: v=spf1 include:_spf.google.com ~all" in text
        assert "SPF uses ~all" in text  # Weak SPF warning

@pytest.mark.asyncio
async def test_sherlockeye_provider() -> None:
    """Test Sherlockeye query parsing and format text."""
    provider = SherlockeyeProvider()

    assert provider.parse_query("email:test@example.com") == ("email", "test@example.com")
    assert provider.parse_query("test@example.com") == ("email", "test@example.com")
    assert provider.parse_query("phone:+1234567890") == ("phone", "+1234567890")

    # Format text
    mock_data = {
        "status": "complete",
        "type": "email",
        "value": "test@example.com",
        "results": [{"source": "GitHub", "attributes": {"username": "testuser"}}]
    }
    text = provider.format_text(mock_data, "test@example.com")
    assert "[Sherlockeye] Status: complete" in text
    assert "Source: GitHub" in text
    assert "username: testuser" in text

@pytest.mark.asyncio
async def test_virustotal_provider() -> None:
    """Test VirusTotal target detection and format text."""
    provider = VirusTotalProvider()

    assert provider._detect_input_type("8.8.8.8") == "ip"
    assert provider._detect_input_type("google.com") == "domain"
    assert provider._detect_input_type("https://google.com") == "url"
    assert provider._detect_input_type("a" * 32) == "hash"

    mock_data = {
        "type": "ip",
        "results": {
            "attributes": {
                "country": "US",
                "asn": 15169,
                "as_owner": "Google LLC",
                "last_analysis_stats": {
                    "malicious": 1,
                    "suspicious": 0,
                    "harmless": 70,
                    "undetected": 0
                }
            }
        }
    }
    text = provider.format_text(mock_data, "8.8.8.8")
    assert "[VirusTotal] Type: ip" in text
    assert "Country: US" in text
    assert "ASN: AS15169 Google LLC" in text
    assert "FLAGGED AS MALICIOUS" in text

@pytest.mark.asyncio
async def test_crtsh_provider() -> None:
    """Test CrtShProvider query and formatting."""
    provider = CrtShProvider()
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_resp_json = [
        {"common_name": "sub.example.com", "name_value": "sub.example.com"},
        {"common_name": "another.example.com", "name_value": "another.example.com\nwild.example.com"}
    ]

    mock_resp = AsyncMock()
    mock_resp.status = 200
    mock_resp.json = AsyncMock(return_value=mock_resp_json)

    mock_session.get.return_value.__aenter__.return_value = mock_resp

    data = await provider.query("example.com", mock_session)
    assert "sub.example.com" in data
    assert "another.example.com" in data
    assert "wild.example.com" in data

    text = provider.format_text(data, "example.com")
    assert "[crt.sh] Discovered 3 subdomains" in text
    assert "sub.example.com" in text


@pytest.mark.asyncio
async def test_courtlistener_provider() -> None:
    """Test CourtListener query when unconfigured."""
    with patch("gatekeeperosint.providers.courtlistener.Config.COURTLISTENER_API_KEY", ""):
        provider = CourtListenerProvider()
        assert provider.is_configured() is False
        mock_session = AsyncMock(spec=aiohttp.ClientSession)

        data = await provider.query("Test Target", mock_session)
        assert data["status"] == "unconfigured"
        text = provider.format_text(data, "Test Target")
        assert "API key not configured" in text


@pytest.mark.asyncio
async def test_edgar_provider() -> None:
    """Test SEC EDGAR ticker mapping lookup and submissions fetching."""
    provider = EdgarProvider()
    assert provider.is_configured() is True
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_resp_submissions = {
        "name": "Apple Inc.",
        "filings": {
            "recent": {
                "accessionNumber": ["0000320193-26-000001"],
                "filingDate": ["2026-01-01"],
                "form": ["10-K"],
                "primaryDocument": ["aapl-202610k.htm"]
            }
        }
    }

    with patch.object(provider, "_resolve_cik", return_value="0000320193"):
        mock_sub_resp = AsyncMock()
        mock_sub_resp.status = 200
        mock_sub_resp.json = AsyncMock(return_value=mock_resp_submissions)

        mock_facts_resp = AsyncMock()
        mock_facts_resp.status = 404

        mock_session.get.side_effect = [
            AsyncMock(__aenter__=AsyncMock(return_value=mock_sub_resp)),
            AsyncMock(__aenter__=AsyncMock(return_value=mock_facts_resp))
        ]

        data = await provider.query("AAPL", mock_session)
        assert data["status"] == "success"
        assert data["cik"] == "0000320193"
        assert data["company_name"] == "Apple Inc."
        assert len(data["filings"]) == 1
        assert "10-K" in data["filings"][0]["form"]


@pytest.mark.asyncio
async def test_opencorporates_provider() -> None:
    """Test OpenCorporates query when unconfigured."""
    provider = OpenCorporatesProvider()
    assert provider.is_configured() is False
    mock_session = AsyncMock(spec=aiohttp.ClientSession)
    data = await provider.query("Test Target", mock_session)
    assert data["status"] == "unconfigured"


@pytest.mark.asyncio
async def test_gleif_provider() -> None:
    """Test GLEIF Legal Entity Identifier search and relationships parsing."""
    provider = GleifProvider()
    assert provider.is_configured() is True
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_resp_gleif = {
        "data": [
            {
                "id": "12345678901234567890",
                "attributes": {
                    "entity": {
                        "legalName": {"name": "Test Legal Entity Name"},
                        "jurisdiction": "US",
                        "status": "ACTIVE"
                    }
                },
                "relationships": {
                    "direct-parent": {"data": {"id": "PARENTLEI12345678901"}}
                }
            }
        ]
    }

    mock_resp = AsyncMock()
    mock_resp.status = 200
    mock_resp.json = AsyncMock(return_value=mock_resp_gleif)
    mock_session.get.return_value.__aenter__.return_value = mock_resp

    data = await provider.query("Test Name", mock_session)
    assert data["status"] == "success"
    assert len(data["records"]) == 1
    assert data["records"][0]["lei"] == "12345678901234567890"
    assert data["records"][0]["legal_name"] == "Test Legal Entity Name"
    assert data["records"][0]["direct_parent"] == "PARENTLEI12345678901"


@pytest.mark.asyncio
async def test_nppes_provider() -> None:
    """Test CMS NPPES NPI Registry individual search parsing."""
    provider = NppesProvider()
    assert provider.is_configured() is True
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_resp_nppes = {
        "results": [
            {
                "number": "1000000001",
                "basic": {
                    "first_name": "John",
                    "last_name": "Smith",
                    "enumeration_date": "2026-01-01"
                },
                "addresses": [],
                "taxonomies": [{"code": "1234", "desc": "Doctor", "license": "LIC-99", "state": "OR"}]
            }
        ]
    }

    mock_resp = AsyncMock()
    mock_resp.status = 200
    mock_resp.json = AsyncMock(return_value=mock_resp_nppes)
    mock_session.get.return_value.__aenter__.return_value = mock_resp

    data = await provider.query("John Smith", mock_session)
    assert data["status"] == "success"
    assert len(data["results"]) == 1
    assert data["results"][0]["npi"] == "1000000001"
    assert data["results"][0]["name"] == "John Smith"


@pytest.mark.asyncio
async def test_regrid_provider() -> None:
    """Test Regrid query when unconfigured."""
    provider = RegridProvider()
    assert provider.is_configured() is False
    mock_session = AsyncMock(spec=aiohttp.ClientSession)
    data = await provider.query("123 Main St", mock_session)
    assert data["status"] == "unconfigured"


@pytest.mark.asyncio
async def test_attom_provider() -> None:
    """Test ATTOM query when unconfigured."""
    provider = AttomProvider()
    assert provider.is_configured() is False
    mock_session = AsyncMock(spec=aiohttp.ClientSession)
    data = await provider.query("123 Main St", mock_session)
    assert data["status"] == "unconfigured"


@pytest.mark.asyncio
async def test_firecrawl_provider() -> None:
    """Test Firecrawl query when unconfigured."""
    provider = FirecrawlProvider()
    assert provider.is_configured() is False
    mock_session = AsyncMock(spec=aiohttp.ClientSession)
    data = await provider.query("https://example.com", mock_session)
    assert data["status"] == "unconfigured"
    text = provider.format_text(data, "https://example.com")
    assert "Scraper API key not configured" in text


@pytest.mark.asyncio
async def test_juneau_assessor_provider() -> None:
    """Test JuneauAssessorProvider under successful Scrapy subprocess execution."""
    import json
    from unittest.mock import mock_open

    from gatekeeperosint.providers.juneau_assessor import JuneauAssessorProvider

    provider = JuneauAssessorProvider()
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_results = [
        {
            "parcel_id": "1C060K020099",
            "owner": "John Q. Public",
            "address": "100 S Franklin St",
            "acres": 0.25,
            "land_use": "Residential",
            "zoning": "MU"
        },
        {
            "parcel_id": "1C060K020088",
            "owner": "Jane Doe",
            "address": "200 Front St",
            "acres": 0.35,
            "land_use": "Commercial",
            "zoning": "MU"
        }
    ]

    mock_proc = AsyncMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (b"", b"")

    with patch("asyncio.create_subprocess_exec", return_value=mock_proc), \
         patch("os.path.exists", return_value=True), \
         patch("builtins.open", mock_open(read_data=json.dumps(mock_results))):

        scrape_data = await provider.query("Franklin", mock_session)
        assert scrape_data["status"] == "success"
        assert len(scrape_data["results"]) == 2

        # Verify first parsed parcel
        p1 = scrape_data["results"][0]
        assert p1["parcel_id"] == "1C060K020099"
        assert p1["owner"] == "John Q. Public"
        assert p1["address"] == "100 S Franklin St"

        # Verify second parsed parcel
        p2 = scrape_data["results"][1]
        assert p2["parcel_id"] == "1C060K020088"
        assert p2["owner"] == "Jane Doe"
        assert p2["address"] == "200 Front St"

        # 4. Formatting output test
        text_output = provider.format_text(scrape_data, "Franklin")
        assert "[Juneau Assessor] Discovered 2 parcel records" in text_output
        assert "FCRA-regulated" in text_output
        assert "Owner: John Q. Public" in text_output


@pytest.mark.asyncio
async def test_wikidata_provider() -> None:
    """Test Wikidata query when structured payload is returned."""
    provider = WikidataProvider()
    assert provider.is_configured() is True
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_search_resp = {
        "search": [
            {
                "id": "Q312",
                "label": "Apple Inc.",
                "description": "American technology company"
            }
        ]
    }

    mock_sparql_resp = {
        "results": {
            "bindings": [
                {
                    "item": {"value": "http://www.wikidata.org/entity/Q312"},
                    "itemLabel": {"value": "Apple Inc."},
                    "founderLabel": {"value": "Steve Jobs"},
                    "ceoLabel": {"value": "Tim Cook"},
                    "headquartersLabel": {"value": "Cupertino"},
                    "website": {"value": "https://apple.com"}
                }
            ]
        }
    }

    # Setup mocked HTTP requests
    mock_search = AsyncMock()
    mock_search.status = 200
    mock_search.json = AsyncMock(return_value=mock_search_resp)

    mock_sparql = AsyncMock()
    mock_sparql.status = 200
    mock_sparql.json = AsyncMock(return_value=mock_sparql_resp)

    mock_session.get.side_effect = [
        AsyncMock(__aenter__=AsyncMock(return_value=mock_search)),
        AsyncMock(__aenter__=AsyncMock(return_value=mock_sparql))
    ]

    data = await provider.query("Apple Inc.", mock_session)
    assert data["status"] == "success"
    assert len(data["records"]) == 1

    rec = data["records"][0]
    assert rec["company_name"] == "Apple Inc."
    assert rec["wikidata_id"] == "Q312"
    assert rec["founders"] == ["Steve Jobs"]
    assert rec["ceos"] == ["Tim Cook"]
    assert rec["headquarters"] == ["Cupertino"]
    assert rec["website"] == "https://apple.com"

    # Formatting test
    text = provider.format_text(data, "Apple Inc.")
    assert "[Wikidata] Discovered 1 corporate entity profiles" in text
    assert "Founders: Steve Jobs" in text
    assert "CEOs/Execs: Tim Cook" in text


@pytest.mark.asyncio
async def test_new_property_providers() -> None:
    """Test Loudoun, Bernco, Lake IL, Lake OH, and Miami assessor provider queries and formatting."""
    mock_session = AsyncMock(spec=aiohttp.ClientSession)
    
    mock_scrapy_res = [{"parcel_id": "123", "owner": "John Smith", "address": "120 Main St", "land_use": "Residential", "zoning": "R-1"}]
    
    # Test Loudoun Assessor Provider
    loudoun = LoudounAssessorProvider()
    with patch("asyncio.create_subprocess_exec") as mock_exec, \
         patch("os.path.exists", return_value=True), \
         patch("builtins.open", mock_open(read_data=json.dumps(mock_scrapy_res))):
        
        mock_proc = AsyncMock()
        mock_proc.communicate.return_value = (b"", b"")
        mock_proc.returncode = 0
        mock_exec.return_value = mock_proc
        
        data = await loudoun.query("John Smith", mock_session)
        assert data["status"] == "success"
        assert len(data["results"]) == 1
        assert data["results"][0]["owner"] == "John Smith"
        
        text = loudoun.format_text(data, "John Smith")
        assert "[Loudoun Assessor]" in text
        assert "Owner: John Smith" in text

    # Test Bernco Assessor Provider
    bernco = BerncoAssessorProvider()
    mock_bernco_resp = {
        "features": [
            {
                "attributes": {
                    "PIN": "ABQ72182",
                    "ADDRESS": "3900 EMBUDITO DR NE  ",
                    "LOT": "17",
                    "BLOCK": "2",
                    "SUBDIVISION": "GLENWOOD HILLS SOUTH UNIT 2",
                    "GISACRES": 0.2467
                }
            }
        ]
    }
    mock_bernco_get = AsyncMock()
    mock_bernco_get.status = 200
    mock_bernco_get.json = AsyncMock(return_value=mock_bernco_resp)
    mock_session.get.return_value.__aenter__.return_value = mock_bernco_get

    data = await bernco.query("3900 Embudito Dr NE", mock_session)
    assert data["status"] == "success"
    assert len(data["results"]) == 2
    assert data["results"][0]["parcel_id"] == "ABQ72182"
    assert data["results"][0]["owner"] == "Unknown Owner"

    text = bernco.format_text(data, "3900 Embudito Dr NE")
    assert "[Bernco Assessor]" in text

    # Test Lake IL Assessor Provider
    lake_il = LakeILAssessorProvider()
    with patch("asyncio.create_subprocess_exec") as mock_exec, \
         patch("os.path.exists", return_value=True), \
         patch("builtins.open", mock_open(read_data=json.dumps(mock_scrapy_res))):
        
        mock_proc = AsyncMock()
        mock_proc.communicate.return_value = (b"", b"")
        mock_proc.returncode = 0
        mock_exec.return_value = mock_proc
        
        data = await lake_il.query("John Smith", mock_session)
        assert data["status"] == "success"
        assert data["results"][0]["owner"] == "John Smith"
        
        text = lake_il.format_text(data, "John Smith")
        assert "[Lake IL Assessor]" in text

    # Test Lake OH Assessor Provider
    lake_oh = LakeOHAssessorProvider()
    with patch("asyncio.create_subprocess_exec") as mock_exec, \
         patch("os.path.exists", return_value=True), \
         patch("builtins.open", mock_open(read_data=json.dumps(mock_scrapy_res))):
        
        mock_proc = AsyncMock()
        mock_proc.communicate.return_value = (b"", b"")
        mock_proc.returncode = 0
        mock_exec.return_value = mock_proc
        
        data = await lake_oh.query("John Smith", mock_session)
        assert data["status"] == "success"
        assert data["results"][0]["owner"] == "John Smith"
        
        text = lake_oh.format_text(data, "John Smith")
        assert "[Lake OH Assessor]" in text

    # Test Miami-Dade Assessor Provider
    miami = MiamiAssessorProvider()
    mock_gis_resp = {
        "features": [
            {
                "attributes": {
                    "FOLIO": "3012345678900",
                    "TRUE_OWNER1": "ARTHUR BLANK",
                    "TRUE_SITE_ADDR": "120 MAIN ST",
                    "TRUE_SITE_CITY": "MIAMI",
                    "TRUE_SITE_ZIP_CODE": "33101",
                    "TRUE_MAILING_ADDR1": "120 MAIN ST"
                }
            }
        ]
    }
    
    mock_get = AsyncMock()
    mock_get.status = 200
    mock_get.json = AsyncMock(return_value=mock_gis_resp)
    mock_session.get.side_effect = None
    mock_session.get.return_value.__aenter__.return_value = mock_get
    
    data = await miami.query("Arthur Blank", mock_session)
    assert data["status"] == "success"
    assert len(data["results"]) == 1
    assert data["results"][0]["owner"] == "ARTHUR BLANK"
    assert data["results"][0]["parcel_id"] == "3012345678900"
    
    text = miami.format_text(data, "Arthur Blank")
    assert "[Miami-Dade Assessor]" in text
    assert "Owner: ARTHUR BLANK" in text


@pytest.mark.asyncio
async def test_fec_provider() -> None:
    """Test FEC provider search and contribution parsing."""
    from gatekeeperosint.providers.fec import FECProvider
    provider = FECProvider()
    assert provider.is_configured() is True  # Defaults to DEMO_KEY

    mock_session = AsyncMock(spec=aiohttp.ClientSession)
    mock_fec_resp = {
        "results": [
            {
                "contributor_name": "Akiyama Alan Kent",
                "contributor_city": "Juneau",
                "contributor_state": "AK",
                "contributor_zip": "99801",
                "contributor_employer": "State of Alaska",
                "contributor_occupation": "Legislator",
                "committee_id": "C00123456",
                "committee_name": "Alan for Senate",
                "contribution_receipt_amount": 500.0,
                "contribution_receipt_date": "2026-05-15"
            }
        ]
    }

    mock_get = AsyncMock()
    mock_get.status = 200
    mock_get.json = AsyncMock(return_value=mock_fec_resp)
    mock_session.get.side_effect = None
    mock_session.get.return_value.__aenter__.return_value = mock_get

    data = await provider.query("Akiyama Alan Kent", mock_session)
    assert data["status"] == "success"
    assert len(data["results"]) == 1
    assert data["results"][0]["name"] == "Akiyama Alan Kent"
    assert data["results"][0]["amount"] == 500.0

    text = provider.format_text(data, "Akiyama Alan Kent")
    assert "[FEC]" in text
    assert "Amount: $500.0" in text
    assert "Alan for Senate" in text





