vault read otpki/config
vault read otpki/roles/service-ec
vault read otpki/cert/ca_chain
vault write otpki/issue/service-ec common_name=service.local