package org.example.testse.jwt;

import io.jsonwebtoken.*;
import org.springframework.stereotype.Component;

import java.util.Date;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;

@Component
public class JwtConfig {

    // 3min
    private long time = 1000 * 60 * 3;
    @Value("${jwt.secret}")
    private String signature;

    public String getJwtToken(String account, String password) {
        JwtBuilder jwtBuilder = Jwts.builder();
        String jwtToken = jwtBuilder
                // header
                .setHeaderParam("typ","JWT")
                .setHeaderParam("alg","HS256")
                // payload
                .claim("account",account)
                .claim("password",password)
                .setExpiration(new Date(System.currentTimeMillis() + time))
                .setId(UUID.randomUUID().toString())
                // signature
                .signWith(SignatureAlgorithm.HS256,signature).compact();

        return jwtToken;
    }

    public Claims explainJwtToken(String token) {
        try {
            JwtParser jwtParser = Jwts.parser();
            Jws<Claims> claims = jwtParser.setSigningKey(signature).parseClaimsJws(token);
            Claims body = claims.getBody();
            return body;
        } catch (Exception e) {
            return null;
        }
    }
}
