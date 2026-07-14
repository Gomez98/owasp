package com.programandoenjava.jwt;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class JwtSpringSecurityApplication {
    public static void main(String[] args) {
        SpringApplication.run(JwtSpringSecurityApplication.class, args);
    }
}
