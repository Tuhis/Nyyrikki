variable "name" {
  description = "Starts the name of everything the module creates: NAME-base, NAME-boundary, and NAME-HUMAN for each human's role."
  type        = string
  default     = "nyyrikki"

  validation {
    condition     = can(regex("^[A-Za-z0-9_+=,.@-]{1,32}$", var.name))
    error_message = "The name must be 1 to 32 characters that IAM allows in a name."
  }
}

variable "web_identity" {
  description = <<-EOT
    What Nyyrikki starts from. Set it for web identity federation: the
    issuer of the cluster's ServiceAccount tokens, which AWS must be able
    to reach on the internet, and Nyyrikki's namespace and ServiceAccount.
    Set it to null for an IAM user with an access key, which you create
    yourself. An account can have one OIDC provider for an issuer: if it
    has one already, give its ARN in existing_provider_arn. It must accept
    the audience sts.amazonaws.com.
  EOT
  type = object({
    issuer                = string
    namespace             = string
    service_account       = string
    existing_provider_arn = optional(string)
  })

  validation {
    condition     = var.web_identity == null || can(regex("^https://[^/?#*]+(/[^?#*]*[^/?#*])?$", var.web_identity.issuer))
    error_message = "The issuer must be an https:// URL without a slash at the end."
  }
  # A wildcard isn't special in the trust policy's StringEquals. Refusing
  # one shows that it wouldn't work.
  validation {
    condition = var.web_identity == null || (
      can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", var.web_identity.namespace)) &&
      can(regex("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", var.web_identity.service_account))
    )
    error_message = "The namespace and service_account must be Kubernetes names."
  }
  # The trust policy's conditions are named after the issuer.
  validation {
    condition = try(var.web_identity.existing_provider_arn, null) == null || try(
      endswith(var.web_identity.existing_provider_arn, ":oidc-provider/${trimprefix(var.web_identity.issuer, "https://")}"), false
    )
    error_message = "existing_provider_arn must be the OIDC provider of the issuer."
  }
}

variable "humans" {
  description = <<-EOT
    The humans whose requests run in this account, by their ID in
    Nyyrikki (human.id in the chart's values). policy_arns are the IAM
    policies that say what the human's role may do, within the boundary.
  EOT
  type = map(object({
    policy_arns = optional(list(string), [])
  }))

  validation {
    condition     = length(var.humans) > 0
    error_message = "At least one human is needed."
  }
  # What STS takes as a source identity.
  validation {
    condition     = alltrue([for id in keys(var.humans) : can(regex("^[A-Za-z0-9_+=,.@-]{2,31}$", id))])
    error_message = "A human's ID must be 2 to 31 letters, digits and _+=,.@- characters."
  }
  validation {
    condition     = !anytrue([for id in keys(var.humans) : contains(["base", "boundary"], lower(id))])
    error_message = "A human can't be called base or boundary: the module uses those names."
  }
}

variable "passable_role_arns" {
  description = "The roles the humans' roles may pass to an AWS service (iam:PassRole), if their policies allow it too. A command can do through the service whatever such a role may do. * and ? stand for any characters."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for arn in var.passable_role_arns : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/.*[^*?/].*$", arn))])
    error_message = "Each must be the ARN of a role, and not of every role."
  }
}

variable "allow_cloudformation_changes" {
  description = "Lets the humans' roles change CloudFormation stacks, and resources through the Cloud Control API, if their policies allow it too. A stack that has a service role runs with that role for whoever updates it, whatever passable_role_arns says. With a powerful one, as CDK's by default, one command can create an IAM user with a key."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags for everything the module creates."
  type        = map(string)
  default     = {}
}
