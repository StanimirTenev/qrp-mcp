resource "aws_lb_listener" "x" {
  certificate_arn = var.cert_arn
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
resource "aws_cloudfront_distribution" "y" {
  viewer_certificate {
    acm_certificate_arn = "arn:aws:acm:us-east-1:123:certificate/abc"
  }
}
