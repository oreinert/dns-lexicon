"""Module provider for DNS24"""

import logging
from argparse import ArgumentParser
from typing import List

import requests

from lexicon.interfaces import Provider as BaseProvider

try:
    import dns.name
    import dns.resolver
except ImportError:
    pass

LOGGER = logging.getLogger(__name__)


class Provider(BaseProvider):
    """Provider class for DNS24"""

    @staticmethod
    def get_nameservers() -> List[str]:
        return ["dns24.ch"]

    @staticmethod
    def configure_parser(parser: ArgumentParser) -> None:
        parser.add_argument("--auth-username", help="specify the userid for authentication")
        parser.add_argument("--auth-password", help="specify the password for authentication")

    def __init__(self, config):
        super(Provider, self).__init__(config)
        self.api_url = "https://dyn.dns24.ch"

    def authenticate(self):
        if not self._get_provider_option("auth_username"):
            raise Exception("Error, auth-username is not defined")
        if not self._get_provider_option("auth_password"):
            raise Exception("Error, auth-password is not defined")

    def cleanup(self) -> None:
        pass

    def create_record(self, rtype, name, content):
        if rtype not in ["A", "AAAA", "TXT", "MX"]:
            LOGGER.warning("DNS24 only supports A, AAAA, TXT and MX records.")
            return False

        if rtype == "TXT":
            if len(content) > 255:
                raise Exception("TXT record content must be 255 characters or less.")
            if "'" in content or '"' in content:
                raise Exception("TXT record content cannot contain single or double quotes.")

        return self._update_dns24_record(rtype, name, content)

    def list_records(self, rtype=None, name=None, content=None):
        full_name = self._full_name(name) if name else self.domain
        if not full_name.endswith("."):
            full_name += "."

        types_to_query = [rtype] if rtype else ["A", "AAAA", "TXT", "MX"]
        
        records = []
        for r_type in types_to_query:
            try:
                answers = self._get_dns_rrset(full_name, r_type)
                for rdata in answers:
                    record = {
                        "type": r_type,
                        "name": full_name.rstrip("."),
                        "ttl": answers.ttl,
                        "id": f"{r_type}-{full_name}",
                    }
                    if r_type == "A":
                        record["content"] = rdata.address
                    elif r_type == "AAAA":
                        record["content"] = rdata.address
                    elif r_type == "TXT":
                        record["content"] = rdata.strings[0].decode("utf-8")
                    elif r_type == "MX":
                        record["content"] = rdata.exchange.to_text().rstrip(".")
                        record["priority"] = rdata.preference
                    
                    records.append(record)
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
                continue

        if content:
            records = [record for record in records if record["content"] == content]

        LOGGER.debug("list_records: %s", records)
        return records

    def update_record(self, identifier, rtype=None, name=None, content=None):
        # DNS24 dynamic DNS doesn't use identifiers, it updates by hostname and type.
        return self._update_dns24_record(rtype, name, content)

    def delete_record(self, identifier=None, rtype=None, name=None, content=None):
        return self._update_dns24_record(rtype, name, "delete")

    def _update_dns24_record(self, rtype, name, data):
        dns24_type = rtype
        if rtype == "MX":
            priority = self._get_lexicon_option("priority")
            if priority is None:
                priority = 10 # Default
            
            if int(priority) == 0:
                dns24_type = "MX0"
            else:
                dns24_type = "MX1"

        query_params = {
            "hostname": self._full_name(name),
            "type": dns24_type,
            "data": data
        }

        response = self._request("GET", "/update", query_params=query_params)
        return response.status_code == 200

    def _request(self, action="GET", url="/", data=None, query_params=None):
        auth = (
            self._get_provider_option("auth_username"),
            self._get_provider_option("auth_password"),
        )
        response = requests.request(
            action,
            self.api_url + url,
            params=query_params,
            auth=auth,
        )
        response.raise_for_status()
        return response

    @staticmethod
    def _get_dns_rrset(name, rtype):
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5
        resolver.timeout = 5
        return resolver.resolve(name, rtype).rrset
