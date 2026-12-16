output "instance" {
  description = "Non-secret runtime identity for the private run ledger."
  value = {
    arn                = aws_lightsail_instance.worker.arn
    name               = aws_lightsail_instance.worker.name
    public_ip_address  = aws_lightsail_instance.worker.public_ip_address
    private_ip_address = aws_lightsail_instance.worker.private_ip_address
    username           = aws_lightsail_instance.worker.username
    run_id             = var.run_id
    expires_at         = var.expires_at
  }
}
