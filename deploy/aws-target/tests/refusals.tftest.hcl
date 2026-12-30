# Values the module must refuse (docs/11 G16).

mock_provider "aws" {}

variables {
  web_identity = {
    issuer          = "https://oidc.example.com/cluster"
    namespace       = "nyyrikki"
    service_account = "nyyrikki-nyyrikki"
  }
  humans = {
    owner = { policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess", "arn:aws:iam::123456789012:policy/deploy"] }
    other = {}
  }
}

run "refuses_every_role" {
  command = plan
  variables {
    passable_role_arns = ["arn:aws:iam::123456789012:role/*"]
  }
  expect_failures = [var.passable_role_arns]
}

run "refuses_every_role_by_a_question_mark" {
  command = plan
  variables {
    passable_role_arns = ["arn:aws:iam::123456789012:role/?*"]
  }
  expect_failures = [var.passable_role_arns]
}

run "refuses_a_star" {
  command = plan
  variables {
    passable_role_arns = ["*"]
  }
  expect_failures = [var.passable_role_arns]
}

run "refuses_no_humans" {
  command = plan
  variables {
    humans = {}
  }
  expect_failures = [var.humans]
}

run "refuses_a_human_called_base" {
  command = plan
  variables {
    humans = { base = {} }
  }
  expect_failures = [var.humans]
}

run "refuses_an_id_sts_does_not_take" {
  command = plan
  variables {
    humans = { "o*" = {} }
  }
  expect_failures = [var.humans]
}

run "refuses_any_service_account" {
  command = plan
  variables {
    web_identity = { issuer = "https://oidc.example.com/cluster", namespace = "nyyrikki", service_account = "*" }
  }
  expect_failures = [var.web_identity]
}

run "refuses_an_issuer_without_tls" {
  command = plan
  variables {
    web_identity = { issuer = "http://oidc.example.com", namespace = "nyyrikki", service_account = "nyyrikki" }
  }
  expect_failures = [var.web_identity]
}

run "refuses_another_issuers_provider" {
  command = plan
  variables {
    web_identity = {
      issuer                = "https://oidc.example.com/cluster"
      namespace             = "nyyrikki"
      service_account       = "nyyrikki"
      existing_provider_arn = "arn:aws:iam::123456789012:oidc-provider/oidc.example.com/other"
    }
  }
  expect_failures = [var.web_identity]
}
