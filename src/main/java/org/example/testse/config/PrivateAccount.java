package org.example.testse.config;


import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "private")   // 前缀
@Data
public class PrivateAccount {
    private String account;
    private String password;
}
