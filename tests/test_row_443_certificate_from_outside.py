"""Row 443 (Alexandra Foster, 09.11.2026; probe linkedin-postove/2026-11-09/proba-foster, 0.44.0):
`certificate_arn = var.vendor_issued_cert_arn` in an `aws_lb_listener` was reported nowhere --
`chosen_outside_files.count` 0 -- while the verdict said every file was read. "I read everything"
and "I saw everything" looked the same.

A certificate an IaC file names by reference, not by its content, is now a place in
`chosen_outside_files` with `kind: certificate_reference`: the certificate, and the key and
algorithm behind it, are in AWS Certificate Manager or IAM, not in the files. No family is claimed.
The spellings, from each tool's documentation (saved in
zadachi/qrp-mcp/triazh-0.55/izpalnenie/izvori/443, 30.11.2026):

- Terraform AWS provider: `certificate_arn` (aws_lb_listener, aws_lb_listener_certificate,
  aws_api_gateway_domain_name, aws_apigatewayv2_domain_name), `regional_certificate_arn`,
  `ssl_certificate_id` (aws_elb), `acm_certificate_arn` and `iam_certificate_id`
  (aws_cloudfront_distribution) -- from `var.`, `data.`, `module.`, `local.` or a literal ARN.
  A reference to a certificate resource of the same configuration (`aws_acm_certificate.x.arn`)
  is not a place.
- CloudFormation: `CertificateArn` (ELBv2 Certificate, ApiGateway DomainName), `SSLCertificateId`
  (ELB Listeners), `AcmCertificateArn`, `IamCertificateId` (CloudFront ViewerCertificate),
  `RegionalCertificateArn` -- from `!Ref`, `Ref:`, `!ImportValue`, `Fn::ImportValue`, `!Sub`, or a
  literal ARN, in YAML and JSON. A `Ref` to a certificate resource of the same template is not.
- CDK: `ListenerCertificate.fromArn(...)` / `from_arn(...)`, `Certificate.fromCertificateArn(...)` /
  `from_certificate_arn(...)`.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qrp_mcp import cyclonedx
from qrp_mcp.scan import scan_directory
from qrp_mcp.server import main


def _places(root: Path, name: str, text: str) -> list[dict]:
    (root / name).write_text(text)
    places = scan_directory(root)["chosen_outside_files"]["places"]
    return [p for p in places if p.get("kind") == "certificate_reference"]


TF = 'resource "aws_lb_listener" "https" {{\n  port     = 443\n  protocol = "HTTPS"\n  {line}\n}}\n'


@pytest.mark.parametrize("line, setting, location", [
    ("certificate_arn   = var.vendor_issued_cert_arn", "certificate_arn", "not determined"),
    ("certificate_arn = data.aws_acm_certificate.issued.arn", "certificate_arn", "not determined"),
    ("certificate_arn = module.certs.listener_arn", "certificate_arn", "not determined"),
    ("certificate_arn = local.cert_arn", "certificate_arn", "not determined"),
    ('certificate_arn = "${var.cert_arn}"', "certificate_arn", "not determined"),
    ('certificate_arn = "arn:aws:acm:eu-west-1:123456789012:certificate/abc"', "certificate_arn", "acm"),
    ('certificate_arn = "arn:aws:iam::123456789012:server-certificate/x"', "certificate_arn", "iam"),
    ("regional_certificate_arn = var.regional", "regional_certificate_arn", "acm"),
    ('ssl_certificate_id = "arn:aws:iam::123456789012:server-certificate/certName"',
     "ssl_certificate_id", "iam"),
    ("acm_certificate_arn = data.aws_acm_certificate.my_domain.arn", "acm_certificate_arn", "acm"),
    ("iam_certificate_id = var.iam_cert", "iam_certificate_id", "iam"),
], ids=lambda v: str(v)[:30])
def test_terraform(tmp_path, line, setting, location):
    places = _places(tmp_path, "main.tf", TF.format(line=line))
    assert len(places) == 1, places
    assert places[0]["setting"] == setting and places[0]["line"] == 4
    assert places[0]["key_location"] == location


@pytest.mark.parametrize("line", [
    "certificate_arn = aws_acm_certificate.site.arn",
    "certificate_arn = aws_acm_certificate_validation.site.certificate_arn",
    "# certificate_arn = var.old",
])
def test_terraform_not_a_place(tmp_path, line):
    assert _places(tmp_path, "main.tf", TF.format(line=line)) == []


CFN_YAML = """AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  CertArn:
    Type: String
Resources:
  Listener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Certificates:
        - {line}
"""


@pytest.mark.parametrize("line, setting", [
    ("CertificateArn: !Ref CertArn", "CertificateArn"),
    ("CertificateArn: !ImportValue shared-cert-arn", "CertificateArn"),
    ("CertificateArn: !Sub 'arn:aws:acm:${AWS::Region}:${AWS::AccountId}:certificate/${CertId}'",
     "CertificateArn"),
    ("CertificateArn: arn:aws:acm:eu-west-1:123456789012:certificate/abc", "CertificateArn"),
    ("SSLCertificateId: !Ref CertArn", "SSLCertificateId"),
    ("AcmCertificateArn: !Ref CertArn", "AcmCertificateArn"),
    ("IamCertificateId: !Ref CertArn", "IamCertificateId"),
    ("RegionalCertificateArn: !Ref CertArn", "RegionalCertificateArn"),
], ids=lambda v: str(v)[:30])
def test_cloudformation_yaml(tmp_path, line, setting):
    places = _places(tmp_path, "stack.yaml", CFN_YAML.format(line=line))
    assert [p["setting"] for p in places] == [setting], places
    assert places[0]["line"] == 10


def test_cloudformation_long_forms(tmp_path):
    yaml_text = CFN_YAML.format(line="CertificateArn:\n            Ref: CertArn")
    assert [p["line"] for p in _places(tmp_path, "a.yaml", yaml_text)] == [10]
    (tmp_path / "a.yaml").unlink()
    yaml_text = CFN_YAML.format(line="CertificateArn:\n            Fn::ImportValue: shared")
    assert [p["line"] for p in _places(tmp_path, "b.yml", yaml_text)] == [10]
    (tmp_path / "b.yml").unlink()
    js = json.dumps({"Resources": {"L": {"Type": "AWS::ElasticLoadBalancingV2::Listener",
                                         "Properties": {"Certificates": [
                                             {"CertificateArn": {"Ref": "CertArn"}}]}}}}, indent=2)
    assert [p["setting"] for p in _places(tmp_path, "stack.json", js)] == ["CertificateArn"]


def test_cloudformation_ref_to_a_certificate_of_the_template_is_not_a_place(tmp_path):
    text = CFN_YAML.format(line="CertificateArn: !Ref SiteCert") + (
        "  SiteCert:\n    Type: AWS::CertificateManager::Certificate\n"
        "    Properties:\n      DomainName: example.com\n")
    assert _places(tmp_path, "stack.yaml", text) == []


@pytest.mark.parametrize("name, text", [
    ("stack.ts", "const c = elbv2.ListenerCertificate.fromArn(props.certArn);\n"),
    ("stack2.ts", "const cert = acm.Certificate.fromCertificateArn(this, 'Cert', certArn);\n"),
    ("stack.py", "cert = elbv2.ListenerCertificate.from_arn(cert_arn)\n"),
    ("stack2.py", "cert = acm.Certificate.from_certificate_arn(self, 'Cert', cert_arn)\n"),
])
def test_cdk(tmp_path, name, text):
    places = _places(tmp_path, name, text)
    assert len(places) == 1 and places[0]["line"] == 1, places


def test_the_probe_through_the_command_line_and_the_cbom(tmp_path):
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "main.tf").write_text(TF.format(line="certificate_arn   = var.vendor_issued_cert_arn"))
    out = tmp_path / "r.json"
    with pytest.raises(SystemExit):
        main(["scan", str(tree), "--no-config", "--level", "full", "--out", str(out)])
    result = json.loads(out.read_text())
    assert result["chosen_outside_files"]["count"] == 1
    assert "certificate_reference" in result["chosen_outside_files"]["meaning"]
    props = {p["name"]: p["value"] for p in cyclonedx.build(scan_directory(tree))["properties"]}
    assert props["qrp:chosen_outside_files:places"] == "main.tf:4"
