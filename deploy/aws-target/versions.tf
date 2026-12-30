terraform {
  # 1.7: the tests mock the provider.
  required_version = ">= 1.7"
  required_providers {
    aws = {
      source = "hashicorp/aws"
      # 5.81: an OIDC provider no longer needs a thumbprint.
      version = ">= 5.81, < 7.0"
    }
  }
}
