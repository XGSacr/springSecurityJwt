package org.example.testse.controller;


import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Claims;
import org.example.testse.config.PrivateAccount;
import org.example.testse.jwt.JwtConfig;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseBody;

import java.util.LinkedHashMap;
import java.util.Map;

@Controller
@RequestMapping("/api")
public class apiController {

    @Autowired
    private JwtConfig jwtConfig;

    @RequestMapping("/hello")
    @ResponseBody
    public String hello() {
        return "hello world";
    }

    @RequestMapping("/security")
    @ResponseBody
    public String security() {
        return "hello security";
    }

    @RequestMapping("/getToken")
    @ResponseBody
    public String getToken(@RequestBody PrivateAccount privateAccount) {
        System.out.println(privateAccount.getAccount() + "==================" + privateAccount.getPassword());
        String jwtToken = jwtConfig.getJwtToken(privateAccount.getAccount(), privateAccount.getPassword());
        return jwtToken;
    }

    @RequestMapping("/explainJwtToken")
    @ResponseBody
    public String explainJwtToken(@RequestHeader("Authorization") String authorize) throws JsonProcessingException {
        Map<String, Object> result = new LinkedHashMap<>();

        Claims admin = null;
        try {
            admin = jwtConfig.explainJwtToken(authorize);
        } catch (Exception e) {
            result.put("errorMessage", "explainJwtToken failed");
            return new ObjectMapper().writeValueAsString(result);
        }
        if (admin == null) {
            result.put("errorMessage", "explainJwtToken failed");
            return new ObjectMapper().writeValueAsString(result);
        }
        result.put("account", admin.get("account"));
        result.put("password", admin.get("password"));
        result.put("expiration", admin.getExpiration());

        // 2. 转成 JSON 字符串返回
        return new ObjectMapper().writeValueAsString(result);

    }
}
