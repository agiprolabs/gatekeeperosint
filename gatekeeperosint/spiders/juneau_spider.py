import re

import scrapy


class JuneauAssessorSpider(scrapy.Spider):
    """Scrapy Spider for crawling and scraping the City and Borough of Juneau Assessor Database."""
    name = "juneau_assessor_spider"
    allowed_domains = ["property.juneau.org"]
    start_urls = ["https://property.juneau.org/search/disclaimer.aspx"]

    # Normal iasWorld requires user agent and sequential requests matching active session state
    custom_settings = {
        'CONCURRENT_REQUESTS': 1,
        'CONCURRENT_REQUESTS_PER_SESSION': 1,
        'DOWNLOAD_DELAY': 0.1,
        'USER_AGENT': 'Mozilla/5.0',
    }

    def __init__(self, target=None, *args, **kwargs):
        super(JuneauAssessorSpider, self).__init__(*args, **kwargs)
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
            ignored = {'juneau', 'ak', 'alaska', '99801', '99802', '99811', '99821', 'st', 'street', 'ln', 'lane', 'rd', 'road', 'dr', 'drive', 'ave', 'avenue', 'w', 'e', 'n', 's', 'west', 'east', 'north', 'south', 'ne', 'nw', 'se', 'sw'}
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
            self.search_url = "https://property.juneau.org/search/commonsearch.aspx?mode=address"
        else:
            self.search_url = "https://property.juneau.org/search/commonsearch.aspx?mode=realprop"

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

        # Check if redirected directly to a single datalet (profile page)
        if 'datalet' in response.url.lower():
            self.log("Redirected directly to single property datalet.")
            idx_match = re.search(r'idx=(\d+)', response.url)
            idx = idx_match.group(1) if idx_match else '1'
            item = {}
            yield from self.parse_profile_response(response, idx, item, is_single_result=True)
        else:
            # Check for multiple rows in the search results
            rows = response.xpath("//tr[contains(@class, 'SearchResults')]")
            self.log(f"Found {len(rows)} matching rows in search results.")

            # Find unique idx values from onclick attributes, preserving order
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
            seen_indices = seen_indices[:20]  # Limit to a maximum of 20 results for performance
            yield from self.crawl_next_idx(response, response.meta['fields'], seen_indices, 0, [])

    def crawl_next_idx(self, response, fields, indices, current_pos, items):
        if current_pos >= len(indices):
            self.log(f"Sequential crawl completed. Yielding {len(items)} items.")
            for item in items:
                yield item
            return

        idx = indices[current_pos]
        self.log(f"Record {current_pos + 1}/{len(indices)}: Starting search refresh for idx={idx}")

        # We GET the empty search page to get a fresh search Viewstate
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

        # POST selection to frmMain of search results page to set active record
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

    def parse_profile_response(self, response, idx, item, is_single_result=False):
        owner_name = response.xpath("//td[@class='DataletHeaderBottom' and @align='left']/text()").get()
        if owner_name:
            owner_name = owner_name.strip()

        parcel_id = response.xpath("//td[contains(@class, 'DataletSideHeading') and contains(., 'Parcel ID')]/following-sibling::td[contains(@class, 'DataletData')]/text()").get()
        address = response.xpath("//td[contains(@class, 'DataletSideHeading') and contains(., 'Address')]/following-sibling::td[contains(@class, 'DataletData')]/text()").get()
        land_use = response.xpath("//td[contains(@class, 'DataletSideHeading') and contains(., 'Land Use Code')]/following-sibling::td[contains(@class, 'DataletData')]/text()").get()
        zoning = response.xpath("//td[contains(@class, 'DataletSideHeading') and contains(., 'Zoning')]/following-sibling::td[contains(@class, 'DataletData')]/text()").get()

        if parcel_id:
            parcel_id = parcel_id.strip()
        if address:
            address = address.strip()
        if land_use:
            land_use = land_use.strip()
        if zoning:
            zoning = zoning.strip()

        if not parcel_id:
            header_parid = response.xpath("//tr[contains(@class, 'DataletHeaderTop')]/td/text()").get()
            if header_parid:
                pid_match = re.search(r'PARID\s*([A-Za-z0-9\-]+)', header_parid)
                if pid_match:
                    parcel_id = pid_match.group(1).strip()

        if not address:
            header_address = response.xpath("//td[contains(@class, 'DataletHeaderBottom') and @align='right']/text()").get()
            if header_address:
                address = header_address.strip()

        if address:
            address = re.sub(r'\s+', ' ', address).strip()

        item.update({
            'parcel_id': parcel_id,
            'address': address,
            'owner': owner_name or 'Unknown Owner',
            'land_use': land_use,
            'zoning': zoning,
        })

        # Request land page
        land_url = f"https://property.juneau.org/Datalets/Datalet.aspx?sIndex=0&idx={idx}&mode=land"

        meta = response.meta.copy() if not is_single_result else {}
        meta.update({
            'idx': idx,
            'item': item,
            'is_single_result': is_single_result
        })

        yield scrapy.Request(
            url=land_url,
            callback=self.parse_land,
            dont_filter=True,
            meta=meta
        )

    def parse_profile(self, response):
        idx = response.meta['idx']
        item = response.meta['item']
        yield from self.parse_profile_response(response, idx, item)

    def parse_land(self, response):
        idx = response.meta['idx']
        item = response.meta['item']

        acres_str = response.xpath("//td[contains(@class, 'DataletSideHeading') and contains(., 'Acres')]/following-sibling::td[contains(@class, 'DataletData')]/text()").get()
        if acres_str:
            try:
                item['acres'] = float(acres_str.replace(',', '').strip())
            except ValueError:
                item['acres'] = acres_str.strip()
        else:
            item['acres'] = None

        # Request residential page
        res_url = f"https://property.juneau.org/Datalets/Datalet.aspx?sIndex=0&idx={idx}&mode=residential"
        yield scrapy.Request(
            url=res_url,
            callback=self.parse_residential,
            dont_filter=True,
            meta=response.meta
        )

    def parse_residential(self, response):
        item = response.meta['item']
        is_single_result = response.meta.get('is_single_result', False)

        year_built = response.xpath("//td[contains(@class, 'DataletSideHeading') and contains(., 'Year Built')]/following-sibling::td[contains(@class, 'DataletData')]/text()").get()
        living_area = response.xpath("//td[contains(@class, 'DataletSideHeading') and contains(., 'Living Area')]/following-sibling::td[contains(@class, 'DataletData')]/text()").get()
        bedrooms = response.xpath("//td[contains(@class, 'DataletSideHeading') and contains(., 'Bedrooms')]/following-sibling::td[contains(@class, 'DataletData')]/text()").get()
        full_baths = response.xpath("//td[contains(@class, 'DataletSideHeading') and contains(., 'Full Baths')]/following-sibling::td[contains(@class, 'DataletData')]/text()").get()

        if year_built:
            item['year_built'] = year_built.strip()
        if living_area:
            item['living_area'] = living_area.strip()
        if bedrooms:
            item['bedrooms'] = bedrooms.strip()
        if full_baths:
            item['full_baths'] = full_baths.strip()

        if is_single_result:
            yield item
        else:
            items = response.meta['items']
            items.append(item)

            yield from self.crawl_next_idx(
                response,
                response.meta['fields'],
                response.meta['indices'],
                response.meta['current_pos'] + 1,
                items
            )
