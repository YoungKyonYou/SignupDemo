package com.example.signindemo.web;

import com.example.signindemo.service.NonceUtil;
import com.example.signindemo.service.TokenService;
import com.example.signindemo.service.ReceiptService;
import com.github.benmanes.caffeine.cache.Cache;
import com.nimbusds.jwt.JWTClaimsSet;
import java.text.ParseException;
import lombok.Data;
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
import java.util.HashMap;
import java.util.Map;

/**
 * 4단계 온보딩(0~3) + 영수증(Receipt) 기반 최종 커밋 플로우 컨트롤러
 *
 * - 진행 토큰(onb): step/mask 진행용 (쿠키)
 * - 완료 토큰(onb_done): 마지막 단계에서 발급, finalize/complete 접근에 사용 (쿠키)
 * - 각 스텝 성공 시 서버가 X-Receipt-{step} 헤더로 JWS 영수증을 내려주고,
 *   프런트는 이를 sessionStorage에 저장. 마지막에 /signup/finalize로 receipts+payload를 제출.
 * - complete에서는 onb/onb_done 쿠키를 정리.
 */
@Controller
@RequestMapping
@RequiredArgsConstructor
public class SignupController {

    private final TokenService tokens;
    private final NonceUtil nonceUtil;
    private final ReceiptService receiptService;
    private final Cache<String, Boolean> jtiCache;

    @Value("${app.onboarding.token-ttl-minutes:10}")
    private long tokTtlMin;

    // 4단계(0~3) 전체 완료 비트마스크 = 0b1111
    private static final int REQUIRED_MASK = (1 << 4) - 1;

    // ===== 진입 & 폼 =====

    @GetMapping("/signup/start")
    public String start(HttpServletRequest req, HttpServletResponse res) {
        String onb = rand(24);
        String token = tokens.issue(onb, 0, 0, Duration.ofMinutes(tokTtlMin)); // step=0, mask=0
        writeCookie(req, res, "onb", token, 60 * 60);     // 진행 토큰
        expireCookie(req, res, "onb_done");               // 이전 완료 토큰 제거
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

    // ===== 단계별 POST (204 + X-Receipt-{step}) =====

    @PostMapping("/signup/step/address")
    public ResponseEntity<Void> submitAddress(@CookieValue("onb") String token,
                                              @RequestParam String nonce,
                                              HttpServletRequest req,
                                              HttpServletResponse res) {
        PrecheckContext ctx = precheck(token, nonce, 0);
        advance(req, res, ctx, 1);

        // 예시 payload (실제 DTO 사용 시 DTO -> Map 변환)
        Map<String,Object> payload = new HashMap<>();
        payload.put("zipcode", req.getParameter("zipcode"));
        payload.put("addr1",   req.getParameter("addr1"));
        payload.put("addr2",   req.getParameter("addr2"));

        // 영수증 발급(예: 30분 TTL)
        String rcpt = receiptService.issueReceiptFromMap(ctx.onb, 0, payload, Duration.ofMinutes(30));
        res.setHeader("X-Receipt-0", rcpt);

        return ResponseEntity.noContent().build();
    }

    @PostMapping("/signup/step/identity")
    public ResponseEntity<Void> submitIdentity(@CookieValue("onb") String token,
                                               @RequestParam String nonce,
                                               HttpServletRequest req,
                                               HttpServletResponse res) {
        PrecheckContext ctx = precheck(token, nonce, 1);
        advance(req, res, ctx, 2);

        Map<String,Object> payload = new HashMap<>();
        payload.put("name", req.getParameter("name"));
        payload.put("dob",  req.getParameter("dob"));

        String rcpt = receiptService.issueReceiptFromMap(ctx.onb, 1, payload, Duration.ofMinutes(30));
        res.setHeader("X-Receipt-1", rcpt);

        return ResponseEntity.noContent().build();
    }

    @PostMapping("/signup/step/phone")
    public ResponseEntity<Void> submitPhone(@CookieValue("onb") String token,
                                            @RequestParam String nonce,
                                            HttpServletRequest req,
                                            HttpServletResponse res) {
        PrecheckContext ctx = precheck(token, nonce, 2);
        advance(req, res, ctx, 3);

        Map<String,Object> payload = new HashMap<>();
        payload.put("phone", req.getParameter("phone"));

        String rcpt = receiptService.issueReceiptFromMap(ctx.onb, 2, payload, Duration.ofMinutes(30));
        res.setHeader("X-Receipt-2", rcpt);

        return ResponseEntity.noContent().build();
    }

    @PostMapping("/signup/step/rrn")
    public ResponseEntity<Void> submitRrn(@CookieValue("onb") String token,
                                          @RequestParam String nonce,
                                          HttpServletRequest req,
                                          HttpServletResponse res) {
        // 마지막 단계: 완료 토큰 발급(쿠키). onb는 여기서 지우지 않음(필터 통과 위해).
        PrecheckContext ctx = precheck(token, nonce, 3);
        finish(req, res, ctx);  // Set-Cookie: onb_done=... (짧은 TTL)

        // 민감정보 최소화: rrn 원문 로그/저장 금지. 파생값만 payload에 포함 예시
        Map<String,Object> payload = new HashMap<>();
        String rrn = req.getParameter("rrn");
        if (rrn != null) {
            String digits = rrn.replaceAll("\\D", "");
            payload.put("rrn_last4", digits.length() >= 4 ? digits.substring(digits.length()-4) : digits);
        }

        String rcpt = receiptService.issueReceiptFromMap(ctx.onb, 3, payload, Duration.ofMinutes(30));
        res.setHeader("X-Receipt-3", rcpt);

        return ResponseEntity.noContent().build(); // 프런트: finalize 호출 후 /signup/complete 이동
    }

    // ===== finalize: receipt 검증 후 커밋 =====

    @PostMapping("/signup/finalize")
    public ResponseEntity<Void> finalizeAll(@CookieValue("onb_done") String finalToken,
                                            @RequestBody FinalizeRequest body) throws ParseException {
        // 1) 완료 토큰(onb_done) 검증
        JWTClaimsSet c = tokens.verify(finalToken);
        boolean done = booleanClaim(c, "done");
        int step = ((Number) c.getClaim("step")).intValue();
        int mask = ((Number) c.getClaim("mask")).intValue();
        if (!done || step < 4 || mask != REQUIRED_MASK) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not completed");
        }
        String onb = (String) c.getClaim("onb");

        // 2) 각 스텝 영수증 검증 + jti 1회성 소모
        receiptService.verifyAndConsumeFromMap(reqOrEmpty(body.getRcpt1(), "rcpt1"), onb, 0, nz(body.getStep1()));
        receiptService.verifyAndConsumeFromMap(reqOrEmpty(body.getRcpt2(), "rcpt2"), onb, 1, nz(body.getStep2()));
        receiptService.verifyAndConsumeFromMap(reqOrEmpty(body.getRcpt3(), "rcpt3"), onb, 2, nz(body.getStep3()));
        receiptService.verifyAndConsumeFromMap(reqOrEmpty(body.getRcpt4(), "rcpt4"), onb, 3, nz(body.getStep4()));

        // 3) 여기서 @Transactional로 본 테이블 커밋
        // userService.commit(onb, body.getStep1(), body.getStep2(), body.getStep3(), body.getStep4());

        return ResponseEntity.noContent().build();
    }

    private static Map<String,Object> nz(Map<String,Object> m) { return m != null ? m : Map.of(); }
    private static String reqOrEmpty(String v, String name) {
        if (v == null || v.isBlank())
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, name + " is required");
        return v;
    }

    @Data
    public static class FinalizeRequest {
        private Map<String,Object> step1;
        private Map<String,Object> step2;
        private Map<String,Object> step3;
        private Map<String,Object> step4;
        private String rcpt1;
        private String rcpt2;
        private String rcpt3;
        private String rcpt4;
    }

    // ===== 완료 페이지 (완료 토큰 필수) =====

    @GetMapping("/signup/complete")
    public String complete(@CookieValue(value = "onb_done", required = false) String finalToken,
                           HttpServletRequest req,
                           HttpServletResponse res) {
        if (finalToken == null) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Missing final token");
        }
        JWTClaimsSet c = tokens.verify(finalToken);

        boolean done = booleanClaim(c, "done");
        int step = ((Number) c.getClaim("step")).intValue();
        int mask = ((Number) c.getClaim("mask")).intValue();

        if (!done || step < 4 || mask != REQUIRED_MASK) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not completed");
        }

        // 완료 토큰 1회용 소모(jti 재사용 차단)
        String jti = c.getJWTID();
        boolean firstUse = jtiCache.asMap().putIfAbsent("final:" + jti, Boolean.TRUE) == null;
        if (!firstUse) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Final token replay");
        }

        // 렌더 후 쿠키 정리
        expireCookie(req, res, "onb_done");
        expireCookie(req, res, "onb");
        return "signup/complete";
    }

    // ===== 내부 유틸 =====

    /** 토큰/nonce/step 일치 사전 검증 */
    private PrecheckContext precheck(String token, String nonce, int expectedStep) {
        JWTClaimsSet c = tokens.verify(token);

        int step = ((Number) c.getClaim("step")).intValue();
        if (step != expectedStep) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invalid step");

        String onb = (String) c.getClaim("onb");
        String jti = c.getJWTID();

        if (!nonceUtil.verify(nonce, onb, step, jti))
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Bad nonce");

        int mask = ((Number) c.getClaim("mask")).intValue();
        return new PrecheckContext(onb, jti, step, mask);
    }

    /** 다음 단계 토큰 발급 */
    private void advance(HttpServletRequest req, HttpServletResponse res, PrecheckContext ctx, int nextStep) {
        boolean firstUse = jtiCache.asMap().putIfAbsent("jti:" + ctx.jti, Boolean.TRUE) == null;
        if (!firstUse) throw new ResponseStatusException(HttpStatus.CONFLICT, "Replay");

        int newMask = ctx.mask | (1 << ctx.step);
        String next = tokens.issue(ctx.onb, nextStep, newMask, Duration.ofMinutes(tokTtlMin));
        writeCookie(req, res, "onb", next, 60 * 60);
    }

    /** 마지막 단계에서 완료 토큰 발급(onb_done) — onb는 여기서 지우지 않음(complete까지 유지) */
    private void finish(HttpServletRequest req, HttpServletResponse res, PrecheckContext ctx) {
        boolean firstUse = jtiCache.asMap().putIfAbsent("jti:" + ctx.jti, Boolean.TRUE) == null;
        if (!firstUse) throw new ResponseStatusException(HttpStatus.CONFLICT, "Replay");

        int newMask = ctx.mask | (1 << ctx.step);
        if (newMask != REQUIRED_MASK)
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not all steps finished");

        // 완료 토큰: step=4(FINAL), done=true, 초단기 TTL(예: 60초)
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

    // ===== 쿠키 유틸: req.isSecure() 기반 Secure 토글 + SameSite=Lax 명시 =====

    private static void writeCookie(HttpServletRequest req, HttpServletResponse res,
                                    String name, String value, int maxAgeSeconds) {
        boolean secure = req.isSecure(); // 프락시면 X-Forwarded-Proto 설정 필요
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
