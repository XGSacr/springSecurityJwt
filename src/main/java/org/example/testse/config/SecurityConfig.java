package org.example.testse.config;


import org.example.testse.filter.PrivateMyFilter;
import org.example.testse.jwt.JwtConfig;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.builders.WebSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.savedrequest.NullRequestCache;

@Configuration
@EnableWebSecurity
public class SecurityConfig extends WebSecurityConfigurerAdapter {

    @Autowired
    private PrivateAccount privateAccount;

    @Autowired
    private JwtConfig jwtConfig;

    public PrivateMyFilter myFilter() {
        return new PrivateMyFilter(privateAccount,jwtConfig);
    }

    @Bean
    public UserDetailsService userDetailsService() {
        InMemoryUserDetailsManager manager = new InMemoryUserDetailsManager();
        manager.createUser(User.withUsername("user").password("password").roles("P1").build());
        return manager;
    }

    // 1. 新增：配置完全忽略的路径（跳过所有 Spring Security 过滤器）
    @Override
    public void configure(WebSecurity web) throws Exception {
        web
                // 配置 /api/getToken 完全忽略 Spring Security 过滤器链
                .ignoring()
                .antMatchers("/api/getToken","/api/explainJwtToken");
    }

    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http
                .csrf().disable()
                .formLogin().disable()
                .httpBasic().disable()
                .logout().disable()
                .sessionManagement().disable()
                .authorizeRequests()
                .anyRequest().authenticated()
                .and()
                .requestCache().requestCache(new NullRequestCache())
                .and()
                .addFilterBefore(myFilter(), UsernamePasswordAuthenticationFilter.class);
    }
}
