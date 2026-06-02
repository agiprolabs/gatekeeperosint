import re
import scrapy

class BerncoAssessorSpider(scrapy.Spider):
    """Scrapy Spider for crawling and scraping the Bernalillo County, NM Assessor Database."""
    name = "bernco_assessor_spider"
    allowed_domains = ["assessor.bernco.gov"]
    start_urls = ["https://assessor.bernco.gov/public.access/search/disclaimer.aspx"]

    custom_settings = {
        'CONCURRENT_REQUESTS': 1,
        'CONCURRENT_REQUESTS_PER_SESSION': 1,
        'DOWNLOAD_DELAY': 0.1,
        'USER_AGENT': 'Mozilla/5.0',
        'DEFAULT_REQUEST_HEADERS': {
            'Connection': 'close',
        },
        'DOWNLOADER_MIDDLEWARES': {
            'scrapy.downloadermiddlewares.httpcompression.HttpCompressionMiddleware': None,
        },
        'SPIDER_MIDDLEWARES': {
            'scrapy.spidermiddlewares.referer.RefererMiddleware': None,
        }
    }

    def __init__(self, target=None, *args, **kwargs):
        super(BerncoAssessorSpider, self).__init__(*args, **kwargs)
        self.target = target or ""

    def parse(self, response):
        self.log(f"Disclaimer page loaded (status {response.status}). Submitting agreement form.")
        yield scrapy.FormRequest.from_response(
            response,
            formname="Form1",
            clickdata={"name": "btAgree"},
            callback=self.after_disclaimer,
            meta={'handle_httpstatus_list': [302]}
        )

    def after_disclaimer(self, response):
        self.log(f"Agreed response status: {response.status}. Dispatching query target.")
        target = self.target.strip()

        if not target:
            self.log("Empty target provided. Closing spider.")
            return

        # Determine query type and fields
        if re.match(r'^[A-Za-z0-9]{12}$', target):
            qtype = 'parcel'
            fields = {'inpParid': target}
        elif re.match(r'^(\d+)\s+([A-Za-z0-9\s#\-\.]+)', target):
            qtype = 'address'
            addr_match = re.match(r'^(\d+)\s+([A-Za-z0-9\s#\-\.]+)', target)
            number = addr_match.group(1)
            street_raw = addr_match.group(2)
            street_words = [w for w in re.split(r'[\s,]+', street_raw) if w]
            ignored = {'bernalillo', 'nm', 'new mexico', 'albuquerque', 'st', 'street', 'ln', 'lane', 'rd', 'road', 'dr', 'drive', 'ave', 'avenue', 'w', 'e', 'n', 's', 'west', 'east', 'north', 'south'}
            street_clean = []
            for w in street_words:
                if w.lower() in ignored:
                    continue
                street_clean.append(w)
            street = " ".join(street_clean) if street_clean else street_words[0]
            fields = {'inpNumber': number, 'inpStreet': street, 'inpUnit': ''}
        else:
            qtype = 'owner'
            fields = {'inpOwner1': target}

        self.log(f"Interpreted query type: {qtype}, fields: {fields}")

        if qtype == 'address':
            self.search_url = "https://assessor.bernco.gov/public.access/search/commonsearch.aspx?mode=address"
        else:
            self.search_url = "https://assessor.bernco.gov/public.access/search/commonsearch.aspx?mode=realprop"

        yield scrapy.Request(
            url=self.search_url,
            callback=self.initial_search,
            meta={'fields': fields}
        )

    def initial_search(self, response):
        fields = response.meta['fields']
        self.log(f"Submitting initial search POST to {response.url} with fields {fields}")
        yield scrapy.FormRequest.from_response(
            response,
            formname="frmMain",
            formdata=fields,
            clickdata={"name": "btSearch"},
            callback=self.parse_initial_search_results,
            meta={'fields': fields}
        )

    def parse_initial_search_results(self, response):
        self.log(f"Initial search results loaded: {response.url} (status {response.status})")

        if 'datalet' in response.url.lower():
            self.log("Redirected directly to single property datalet.")
            idx_match = re.search(r'idx=(\d+)', response.url)
            idx = idx_match.group(1) if idx_match else '1'
            item = {}
            yield from self.parse_profile_response(response, idx, item, is_single_result=True)
        else:
            rows = response.xpath("//tr[contains(@class, 'SearchResults')]")
            self.log(f"Found {len(rows)} matching rows in search results.")

            seen_indices = []
            for row in rows:
                onclick = row.xpath("@onclick").get()
                if onclick:
                    idx_match = re.search(r'idx=(\d+)', onclick)
                    if idx_match:
                        idx_val = idx_match.group(1)
                        if idx_val not in seen_indices:
                            seen_indices.append(idx_val)

            self.log(f"Ordered unique datalet indices to fetch: {seen_indices}")
            seen_indices = seen_indices[:20]
            yield from self.crawl_next_idx(response, response.meta['fields'], seen_indices, 0, [])

    def crawl_next_idx(self, response, fields, indices, current_pos, items):
        if current_pos >= len(indices):
            self.log(f"Sequential crawl completed. Yielding {len(items)} items.")
            for item in items:
                yield item
            return

        idx = indices[current_pos]
        self.log(f"Record {current_pos + 1}/{len(indices)}: Starting search refresh for idx={idx}")

        yield scrapy.Request(
            url=self.search_url,
            callback=self.run_search_for_idx,
            dont_filter=True,
            meta={
                'fields': fields,
                'indices': indices,
                'current_pos': current_pos,
                'items': items,
                'idx': idx,
                'item': {}
            }
        )

    def run_search_for_idx(self, response):
        fields = response.meta['fields']
        self.log(f"Posting search query for viewstate refresh (idx={response.meta['idx']})")
        yield scrapy.FormRequest.from_response(
            response,
            formname="frmMain",
            formdata=fields,
            clickdata={"name": "btSearch"},
            callback=self.select_idx_from_results,
            dont_filter=True,
            meta=response.meta
        )

    def select_idx_from_results(self, response):
        idx = response.meta['idx']
        self.log(f"Submitting selection POST for idx={idx} from search results page")
        yield scrapy.FormRequest.from_response(
            response,
            formname="frmMain",
            formdata={
                'hdAction': 'Link',
                'hdLink': f"../Datalets/Datalet.aspx?sIndex=0&idx={idx}"
            },
            callback=self.parse_profile,
            dont_filter=True,
            meta=response.meta
        )

    def parse_profile(self, response):
        idx = response.meta['idx']
        item = response.meta['item']
        self.log(f"Profile page loaded for idx={idx}: {response.url}")
        yield from self.parse_profile_response(response, idx, item)

    def parse_profile_response(self, response, idx, item, is_single_result=False):
        owner_el = response.xpath("//td[contains(@class, 'DataletSideHeading') and (normalize-space(.)='Owner Name' or normalize-space(.)='Owner' or normalize-space(.)='Parcel Owner')]/following-sibling::td[contains(@class, 'DataletData')]")
        owner_name = owner_el.xpath("string(.)").get() if owner_el else None
        if not owner_name:
            owner_name = response.xpath("//td[@class='DataletHeaderBottom' and @align='left']/text()").get()

        parcel_id = response.xpath("//td[contains(@class, 'DataletSideHeading') and (normalize-space(.)='Parcel ID' or normalize-space(.)='Parcel Number' or normalize-space(.)='Parcel Number:')]/following-sibling::td[contains(@class, 'DataletData')]/text()").get()
        if not parcel_id:
            parcel_el = response.xpath("//td[contains(@class, 'DataletSideHeading') and (normalize-space(.)='Parcel ID' or normalize-space(.)='Parcel Number' or normalize-space(.)='Parcel Number:')]/following-sibling::td[contains(@class, 'DataletData')]")
            parcel_id = parcel_el.xpath("string(.)").get() if parcel_el else None
        if not parcel_id:
            parcel_id = response.xpath("//input[@id='hdPin' or @id='hdXPin' or @id='hdParid']/@value").get()
        if not parcel_id:
            text_match = re.search(r'(?:Parcel Number|PARID|Parcel ID)[:\s ]+([A-Za-z0-9\-]+)', response.text, re.IGNORECASE)
            if text_match:
                parcel_id = text_match.group(1).strip()

        address_el = response.xpath("//td[contains(@class, 'DataletSideHeading') and (normalize-space(.)='Address' or normalize-space(.)='Site Address' or normalize-space(.)='Property Address' or normalize-space(.)='Location')]/following-sibling::td[contains(@class, 'DataletData')]")
        address = address_el.xpath("string(.)").get() if address_el else None
        if not address:
            header_addr = response.xpath("//td[@class='DataletHeaderBottom' and @align='right']/text()").get()
            if header_addr:
                address = header_addr
        if not address:
            fallback_el = response.xpath("//td[contains(@class, 'DataletSideHeading') and (normalize-space(.)='Owner Mailing Address' or normalize-space(.)='Mailing Address')]/following-sibling::td[contains(@class, 'DataletData')]")
            address = fallback_el.xpath("string(.)").get() if fallback_el else None
        if not address:
            text_match = re.search(r'(?:Parcel Address|Address)[:\s ]+([^<\r\n]+)', response.text, re.IGNORECASE)
            if text_match:
                address = text_match.group(1).strip()

        land_use_el = response.xpath("//td[contains(@class, 'DataletSideHeading') and contains(., 'Land Use')]/following-sibling::td[contains(@class, 'DataletData')]")
        land_use = land_use_el.xpath("string(.)").get() if land_use_el else None
        
        zoning_el = response.xpath("//td[contains(@class, 'DataletSideHeading') and contains(., 'Zoning')]/following-sibling::td[contains(@class, 'DataletData')]")
        zoning = zoning_el.xpath("string(.)").get() if zoning_el else None

        if owner_name:
            owner_name = owner_name.strip()
        if parcel_id:
            parcel_id = parcel_id.strip()
        if address:
            address = address.strip()
        if land_use:
            land_use = land_use.strip()
        if zoning:
            zoning = zoning.strip()

        item['parcel_id'] = parcel_id or ""
        item['address'] = address or ""
        item['owner'] = owner_name or ""
        item['land_use'] = land_use or ""
        item['zoning'] = zoning or ""
        item['source_jurisdiction'] = "Bernalillo County, NM"

        if is_single_result:
            yield item
        else:
            items = response.meta['items']
            items.append(item)
            yield from self.crawl_next_idx(response, response.meta['fields'], response.meta['indices'], response.meta['current_pos'] + 1, items)
