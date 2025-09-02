package org.example.testse.filter;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Claims;
import org.example.testse.config.PrivateAccount;
import org.example.testse.jwt.JwtConfig;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.*;
import java.io.IOException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.util.HashMap;
import java.util.Map;

public class PrivateMyFilter extends OncePerRequestFilter {
    private PrivateAccount privateAccount;

    private JwtConfig jwtConfig;

    public PrivateMyFilter(PrivateAccount privateAccount, JwtConfig jwtConfig) {
        this.privateAccount = privateAccount;
        this.jwtConfig = jwtConfig;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse resp, FilterChain filterChain) throws ServletException, IOException {
        System.out.println("Loading MyFilter Start");

        // 1. 得到请求头
        String authorization = req.getHeader("Authorization");
        if (authorization == null) {
            sendJson(resp, 401, "401", "Authorization header missing");
            return;
        }
        Claims claims = jwtConfig.explainJwtToken(authorization);
        if (claims == null) {
            sendJson(resp, 401, "401", "Authorization header invalid");
            return;
        }
        // 获得账号与密码
        String account = (String) claims.get("account");
        String password = (String) claims.get("password");
        if (account == null || password == null) {
            sendJson(resp, 401, "401", "Authorization header invalid");
            return;
        }

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        Authentication authentication = new TestingAuthenticationToken("username", "paassword", "ROLE_USER");
        if (!account.equals(privateAccount.getAccount()) && !password.equals(privateAccount.getPassword())) {
            sendJson(resp, 401, "401", "Authorization header invalid");
            return;
        }
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);

        filterChain.doFilter(req, resp);
        System.out.println("Loading MyFilter End");
    }

    /* ========== 工具：输出 JSON ========== */
    private void sendJson(HttpServletResponse resp, int status,
                          String code, String message) throws IOException {
        resp.setStatus(status);
        resp.setContentType("application/json;charset=UTF-8");

        Map<String, String> body = new HashMap<>();
        body.put("code", code);
        body.put("message", message);
        resp.getWriter().write(new ObjectMapper().writeValueAsString(body));
    }

}
