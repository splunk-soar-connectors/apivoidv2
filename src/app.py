# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from soar_sdk.abstract import SOARClient
from soar_sdk.app import App
from soar_sdk.exceptions import ActionFailure, AssetMisconfiguration
from soar_sdk.logging import getLogger

from . import apivoid_consts as consts
from .actions.domain_reputation import (
    DomainReputationDetails,
    DomainReputationParams,
    DomainReputationSummary,
)
from .actions.domain_reputation import domain_reputation as domain_reputation_action
from .actions.get_cert_info import (
    CertificateDetails,
    CertificateSummary,
    GetCertInfoParams,
)
from .actions.get_cert_info import get_cert_info as get_cert_info_action
from .actions.ip_reputation import (
    IpReputationDetails,
    IpReputationParams,
    IpReputationSummary,
)
from .actions.ip_reputation import ip_reputation as ip_reputation_action
from .asset import Asset
from .rest_api_client import _make_api_request

logger = getLogger()


app = App(
    name="APIvoid v2",
    app_type="reputation",
    logo="logo_apivoid.svg",
    logo_dark="logo_apivoid_dark.svg",
    product_vendor="APIVoid",
    product_name="APIVoid v2",
    publisher="Splunk",
    appid="a1066f2e-bd10-4607-bb3d-e4df99fe6d7f",
    fips_compliant=False,
    asset_cls=Asset,
)


# Test Connectivity Action
@app.test_connectivity()
def test_connectivity(soar: SOARClient, asset: Asset) -> None:
    """Test connectivity to APIVoid v2 API"""
    logger.progress(consts.MSG_CONNECTING_TO_SERVER)

    try:
        # Test API connectivity with SSL Info endpoint
        params = {"host": consts.TEST_DOMAIN}
        data = _make_api_request(consts.ENDPOINT_SSL_INFO, asset, params)

        # Validate response structure
        if not data.get(consts.KEY_CERTIFICATE):
            raise AssetMisconfiguration(consts.ERROR_UNEXPECTED_RESPONSE)

        logger.progress(consts.MSG_TEST_CONNECTIVITY_PASSED)

    except Exception as e:
        logger.error(consts.MSG_TEST_CONNECTIVITY_FAILED)
        raise ActionFailure(
            f"{consts.MSG_TEST_CONNECTIVITY_FAILED}: {e!s}",
            action_name="test connectivity",
        ) from e


# Register actions (callables so runtime import works on Phantom)
app.register_action(
    get_cert_info_action,
    read_only=True,
    description="Query certificate information for a domain",
    action_type="investigate",
    params_class=GetCertInfoParams,
    output_class=CertificateDetails,
    summary_type=CertificateSummary,
    render_as="table",
)
app.register_action(
    ip_reputation_action,
    read_only=True,
    description="Check IP address reputation against blacklists",
    action_type="investigate",
    params_class=IpReputationParams,
    output_class=IpReputationDetails,
    summary_type=IpReputationSummary,
    render_as="table",
)
app.register_action(
    domain_reputation_action,
    read_only=True,
    description="Check domain reputation against blacklists",
    action_type="investigate",
    params_class=DomainReputationParams,
    output_class=DomainReputationDetails,
    summary_type=DomainReputationSummary,
    render_as="table",
)


if __name__ == "__main__":
    app.cli()
