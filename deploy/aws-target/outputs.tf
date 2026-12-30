output "human_role_arns" {
  description = "Each human's role: roleARN of the target in the chart's values."
  value       = { for id, r in aws_iam_role.human : id => r.arn }
}

output "human_role_names" {
  description = "The names of the humans' roles, to attach more policies to."
  value       = { for id, r in aws_iam_role.human : id => r.name }
}

output "base_role_arn" {
  description = "With federation: baseRoleARN of the target in the chart's values. Otherwise null."
  value       = one(aws_iam_role.base[*].arn)
}

output "base_user_name" {
  description = "Without federation: the IAM user to make an access key for. Otherwise null."
  value       = one(aws_iam_user.base[*].name)
}
