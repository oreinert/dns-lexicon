import pytest
from unittest import mock
from integration_tests import IntegrationTestsV2
from lexicon.config import ConfigResolver
from lexicon._private.providers.dns24 import Provider

try:
    import dns.resolver
except ImportError:
    pass

class TestDns24Provider(IntegrationTestsV2):
    """Integration tests for DNS24"""

    provider_name = "dns24"
    domain = "example.com"

    def _filter_headers(self):
        return ["Authorization"]

    def _filter_query_parameters(self):
        return ["hostname", "data"]

    @pytest.mark.skip(reason="DNS24 dynamic DNS only supports A, AAAA, TXT and MX")
    def test_provider_when_calling_create_record_for_CNAME_with_valid_name_and_content(self):
        return

    @pytest.mark.skip(reason="DNS24 dynamic DNS does not support authentication")
    def test_provider_authenticate(self):
        return

    @pytest.mark.skip(reason="DNS24 dynamic DNS does not support authentication")
    def test_provider_authenticate_with_unmanaged_domain_should_fail(self):
        return

    @pytest.mark.skip(reason="DNS24 dynamic DNS does not support TTL")
    def test_provider_when_calling_list_records_after_setting_ttl(self):
        return

    # Mock DNS queries for list_records as DNS24 doesn't support listing via API
    @mock.patch.object(Provider, "_get_dns_rrset")
    def test_provider_when_calling_list_records_with_no_arguments_should_list_all(self, mock_rrset):
        # This is a bit tricky because IntegrationTestsV2 expects VCR to handle the requests.
        # But list_records in dns24 provider doesn't call _request, it calls _get_dns_rrset.
        # So we can mock _get_dns_rrset even in integration tests.
        
        # We need to provide enough side effects for all queries in list_records
        # default queries are A, AAAA, TXT, MX
        mock_rrset.side_effect = [
            dns.resolver.NoAnswer, # A
            dns.resolver.NoAnswer, # AAAA
            dns.resolver.NoAnswer, # TXT
            dns.resolver.NoAnswer, # MX
        ]
        super().test_provider_when_calling_list_records_with_no_arguments_should_list_all()

    @mock.patch.object(Provider, "_get_dns_rrset")
    def test_provider_when_calling_create_record_with_duplicate_records_should_be_noop(self, mock_rrset):
        mock_rrset.side_effect = [
            dns.resolver.NoAnswer, # A
            dns.resolver.NoAnswer, # AAAA
            dns.rrset.from_text("example.com.", 3600, "IN", "TXT", "content"), # TXT
            dns.resolver.NoAnswer, # MX
        ]
        super().test_provider_when_calling_create_record_with_duplicate_records_should_be_noop()

    # Additional unit tests for specific DNS24 logic
    def test_dns24_mx_priority_mapping(self):
        def create_provider(priority=None):
            config = ConfigResolver()
            config.with_dict({
                "provider_name": "dns24",
                "domain": "example.com",
                "auth_username": "u",
                "auth_password": "p",
                "priority": priority
            })
            return Provider(config)

        with mock.patch.object(Provider, "_request") as mock_request:
            mock_request.return_value = mock.Mock(status_code=200)

            # MX with priority 0 -> MX0
            create_provider(priority=0).create_record("MX", "test", "mail.example.com")
            mock_request.assert_called_with("GET", "/update", query_params={
                "hostname": "test.example.com",
                "type": "MX0",
                "data": "mail.example.com"
            })

            # MX with priority 10 -> MX1
            create_provider(priority=10).create_record("MX", "test", "mail.example.com")
            mock_request.assert_called_with("GET", "/update", query_params={
                "hostname": "test.example.com",
                "type": "MX1",
                "data": "mail.example.com"
            })

            # Default priority -> MX1
            create_provider(priority=None).create_record("MX", "test", "mail.example.com")
            mock_request.assert_called_with("GET", "/update", query_params={
                "hostname": "test.example.com",
                "type": "MX1",
                "data": "mail.example.com"
            })

    def test_dns24_txt_validation(self):
        config = ConfigResolver()
        config.with_dict({"provider_name": "dns24", "domain": "example.com", "auth_username": "u", "auth_password": "p"})
        provider = Provider(config)
        
        with pytest.raises(Exception, match="TXT record content must be 255 characters or less"):
            provider.create_record("TXT", "test", "a" * 256)
            
        with pytest.raises(Exception, match="TXT record content cannot contain single or double quotes"):
            provider.create_record("TXT", "test", "contains ' quote")
            
        with pytest.raises(Exception, match="TXT record content cannot contain single or double quotes"):
            provider.create_record("TXT", "test", 'contains " quote')
