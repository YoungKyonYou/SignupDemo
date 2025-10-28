package com.example.signindemo.security;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

@EnableWebSecurity
@Configuration
@RequiredArgsConstructor
public class SecurityConfig {

    // 새 DSL에서 쓸 AuthorizationManager
    private final AuthorizationManager<RequestAuthorizationContext> onboardingAuthz;

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
                // ⚠️ 세션 기반이면 CSRF를 켜는 게 원칙이지만, 요청대로 비활성화
                .csrf().disable()

                // ✅ STATELESS 제거. 세션을 필요 시 생성(기본값이 IF_REQUIRED이지만 명시해둠)
                .sessionManagement()
                .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                .sessionFixation().migrateSession() // JSESSIONID 재발급(권장)
                .and()

                .exceptionHandling()
                .authenticationEntryPoint((req, res, e) -> res.sendRedirect("/signup/start"))
                .accessDeniedHandler((req, res, e) -> res.sendRedirect("/signup/start"))
                .and()

                // ✅ 새 DSL: AuthorizationManager 직접 전달 가능
                .authorizeHttpRequests(auth -> auth
                        .antMatchers("/css/**", "/js/**", "/images/**", "/signup/start").permitAll()
                        .antMatchers("/signup", "/signup/**").access(onboardingAuthz) // 여기만 커스텀 권한
                        .anyRequest().permitAll() // 필요하면 authenticated()로 바꾸세요
                )

                .formLogin().disable()
                .logout().disable();

        return http.build();
    }
}
