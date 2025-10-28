package com.example.signindemo.web;

import com.example.signindemo.service.NonceUtil;
import com.example.signindemo.service.TokenService;
import com.github.benmanes.caffeine.cache.Cache;
import com.nimbusds.jwt.JWTClaimsSet;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;

@Controller
@RequestMapping
@RequiredArgsConstructor
public class SignupController {

    private final TokenService tokens;
    private final NonceUtil nonceUtil;
    private final Cache<String, Boolean> jtiCache;

    @Value("${app.onboarding.token-ttl-minutes:10}")
    private long tokTtlMin;

    private static final int REQUIRED_MASK = (1 << 4) - 1; // 0b1111

    // 진입 & 폼
    @GetMapping("/signup/start")
    public String start(HttpServletRequest req, HttpServletResponse res) {
        String onb = rand(24);
        String token = tokens.issue(onb, 0, 0, Duration.ofMinutes(tokTtlMin));
        writeCookie(req, res, "onb", token, 60 * 60);
        expireCookie(req, res, "onb_done");
        return "redirect:/signup";
    }

    @GetMapping("/signup")
    public String form(HttpServletRequest req, Model model) {
        JWTClaimsSet c = (JWTClaimsSet) req.getAttribute("claims");
        int step = ((Number) c.getClaim("step")).intValue();
        String onb = (String) c.getClaim("onb");
        String jti = c.getJWTID();
        String nonce = nonceUtil.issue(onb, step, jti);
        model.addAttribute("signup", new SignupVm(step, nonce));
        return "signup/form";
    }

    // 단계별 POST
    @PostMapping("/signup/step/address")
    public ResponseEntity<Void> submitAddress(@CookieValue("onb") String token,
                                              @RequestParam String nonce,
                                              HttpServletRequest req,
                                              HttpServletResponse res) {
        PrecheckContext ctx = precheck(token, nonce, 0);
        advance(req, res, ctx, 1);
        return ResponseEntity.noContent().build(); // 204
    }

    @PostMapping("/signup/step/identity")
    public ResponseEntity<Void> submitIdentity(@CookieValue("onb") String token,
                                               @RequestParam String nonce,
                                               HttpServletRequest req,
                                               HttpServletResponse res) {
        PrecheckContext ctx = precheck(token, nonce, 1);
        advance(req, res, ctx, 2);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/signup/step/phone")
    public ResponseEntity<Void> submitPhone(@CookieValue("onb") String token,
                                            @RequestParam String nonce,
                                            HttpServletRequest req,
                                            HttpServletResponse res) {
        PrecheckContext ctx = precheck(token, nonce, 2);
        advance(req, res, ctx, 3);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/signup/step/rrn")
    public ResponseEntity<Void> submitRrn(@CookieValue("onb") String token,
                                          @RequestParam String nonce,
                                          HttpServletRequest req,
                                          HttpServletResponse res) {
        // 마지막 단계: 완료 토큰 발급(쿠키), 여기서는 절대 redirect 안 함!
        PrecheckContext ctx = precheck(token, nonce, 3);
        finish(req, res, ctx);                // Set-Cookie: onb_done=...
        return ResponseEntity.noContent().build(); // 204 → 프런트 JS가 location.assign('/signup/complete')
    }

    // 완료 페이지 (완료 토큰 필수)
    @GetMapping("/signup/complete")
    public String complete(@CookieValue(value = "onb_done", required = false) String finalToken,
                           HttpServletRequest req,
                           HttpServletResponse res) {
        if (finalToken == null) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Missing final token");

        JWTClaimsSet c = tokens.verify(finalToken);
        boolean done = booleanClaim(c, "done");
        int step = ((Number) c.getClaim("step")).intValue();
        int mask = ((Number) c.getClaim("mask")).intValue();

        if (!done || step < 4 || mask != REQUIRED_MASK)
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not completed");

        String jti = c.getJWTID();
        boolean firstUse = jtiCache.asMap().putIfAbsent("final:" + jti, Boolean.TRUE) == null;
        if (!firstUse) throw new ResponseStatusException(HttpStatus.CONFLICT, "Final token replay");

        // ✅ 여기서 최종적으로 정리
        expireCookie(req, res, "onb_done");
        expireCookie(req, res, "onb");
        return "signup/complete";
    }

    // ===== 내부 유틸 =====

    private PrecheckContext precheck(String token, String nonce, int expectedStep) {
        JWTClaimsSet c = tokens.verify(token);

        int step = ((Number) c.getClaim("step")).intValue();
        if (step != expectedStep)
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invalid step");

        String onb = (String) c.getClaim("onb");
        String jti = c.getJWTID();

        if (!nonceUtil.verify(nonce, onb, step, jti))
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Bad nonce");

        int mask = ((Number) c.getClaim("mask")).intValue();
        return new PrecheckContext(onb, jti, step, mask);
    }

    /** 진행 토큰 갱신 – 같은 유틸로 쿠키 기록(헤더 방식, SameSite=Lax, Secure 토글) */
    private void advance(HttpServletRequest req, HttpServletResponse res, PrecheckContext ctx, int nextStep) {
        boolean firstUse = jtiCache.asMap().putIfAbsent("jti:" + ctx.jti, Boolean.TRUE) == null;
        if (!firstUse) throw new ResponseStatusException(HttpStatus.CONFLICT, "Replay");

        int newMask = ctx.mask | (1 << ctx.step);
        String next = tokens.issue(ctx.onb, nextStep, newMask, Duration.ofMinutes(tokTtlMin));
        writeCookie(req, res, "onb", next, 60 * 60);
    }

    /** 마지막 단계: 진행쿠키 제거 → 완료쿠키 발급(Set-Cookie) */
    private void finish(HttpServletRequest req, HttpServletResponse res, PrecheckContext ctx) {
        boolean firstUse = jtiCache.asMap().putIfAbsent("jti:" + ctx.jti, Boolean.TRUE) == null;
        if (!firstUse) throw new ResponseStatusException(HttpStatus.CONFLICT, "Replay");

        int newMask = ctx.mask | (1 << ctx.step);
        if (newMask != REQUIRED_MASK)
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not all steps finished");

        // ❌ 여기서 onb 지우지 마세요 (필터가 complete 진입 전에 필요로 할 수 있음)
        // expireCookie(req, res, "onb");

        String finalToken = tokens.issueFinal(ctx.onb, 4, newMask, true, Duration.ofSeconds(60));
        writeCookie(req, res, "onb_done", finalToken, 60);
    }

    private static class PrecheckContext {
        private final String onb;
        private final String jti;
        private final int step;
        private final int mask;
        private PrecheckContext(String onb, String jti, int step, int mask) {
            this.onb = onb; this.jti = jti; this.step = step; this.mask = mask;
        }
    }

    // ===== 쿠키 유틸 (SameSite=Lax, HTTPS일 때만 Secure) =====

    private static void writeCookie(HttpServletRequest req, HttpServletResponse res,
                                    String name, String value, int maxAgeSeconds) {
        boolean secure = req.isSecure(); // 프락시 환경이면 X-Forwarded-Proto 설정 필요
        StringBuilder sb = new StringBuilder();
        sb.append(name).append("=").append(value)
                .append("; Max-Age=").append(maxAgeSeconds)
                .append("; Path=/")
                .append("; HttpOnly");
        if (secure) sb.append("; Secure");
        sb.append("; SameSite=Lax");
        res.addHeader("Set-Cookie", sb.toString());
    }

    private static void expireCookie(HttpServletRequest req, HttpServletResponse res, String name) {
        boolean secure = req.isSecure();
        StringBuilder sb = new StringBuilder();
        sb.append(name).append("=; Max-Age=0; Path=/; HttpOnly");
        if (secure) sb.append("; Secure");
        sb.append("; SameSite=Lax");
        res.addHeader("Set-Cookie", sb.toString());
    }

    // ===== 기타 =====

    private static String rand(int bytes) {
        byte[] b = new byte[bytes];
        new SecureRandom().nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static boolean booleanClaim(JWTClaimsSet c, String name) {
        Object v = c.getClaim(name);
        if (v instanceof Boolean) return (Boolean) v;
        if (v instanceof String) return Boolean.parseBoolean((String) v);
        return false;
    }
}
