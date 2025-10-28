package com.example.signindemo.service;

import com.example.signindemo.util.ReceiptUtil;
import com.github.benmanes.caffeine.cache.Cache;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * 스텝 "영수증(receipt)" JWS 발급/검증 서비스.
 *
 * receipt 클레임:
 * - sub: "onboarding-receipt"
 * - jti: 고유 식별자(1회성 소모)
 * - onb: 온보딩 식별자
 * - step: 스텝 번호(0..3)
 * - rcpt: true (receipt 마커)
 * - payloadHash: 정규화 JSON의 SHA-256(Base64URL)
 * - exp: 만료
 *
 * 검증 시:
 * - 서명/만료 OK
 * - rcpt=true, sub 일치
 * - onb/step 기대값과 일치
 * - payloadHash == 전달받은 payload의 해시
 * - jti 1회성 소모(재사용 금지)
 */
@Service
@RequiredArgsConstructor
public class ReceiptService {

    private final RSASSASigner signer;       // KeyConfig에서 쓰던 RSA 서명자 재사용
    private final RSASSAVerifier verifier;   // 검증자
    private final JWSAlgorithm alg;          // 예: RS256
    private final Cache<String, Boolean> jtiCache; // 재사용 방지(이미 주입해서 쓰는 Caffeine)

    // ===== 발급 =====

    /** payload(Map)를 받아 영수증 발급 */
    public String issueReceiptFromMap(String onb, int step, Map<String,Object> payload, Duration ttl) {
        String canon = ReceiptUtil.toCanonicalJson(payload);
        return issueReceiptFromJson(onb, step, canon, ttl);
    }

    /** payload(JSON 문자열)를 받아 영수증 발급 */
    public String issueReceiptFromJson(String onb, int step, String payloadJson, Duration ttl) {
        String payloadHash = ReceiptUtil.sha256Base64UrlFromJson(payloadJson);
        return sign(buildClaims(onb, step, payloadHash, ttl));
    }

    private JWTClaimsSet buildClaims(String onb, int step, String payloadHash, Duration ttl) {
        Instant now = Instant.now();
        String jti = UUID.randomUUID().toString(); // 1회성 식별자

        return new JWTClaimsSet.Builder()
                .subject("onboarding-receipt")
                .jwtID(jti)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(ttl)))
                .claim("onb", onb)
                .claim("step", step)
                .claim("rcpt", true)
                .claim("payloadHash", payloadHash)
                .build();
    }

    private String sign(JWTClaimsSet claims) {
        try {
            JWSHeader header = new JWSHeader.Builder(alg).type(JOSEObjectType.JWT).build();
            SignedJWT jwt = new SignedJWT(header, claims);
            jwt.sign(signer);
            return jwt.serialize();
        } catch (Exception e) {
            throw new IllegalStateException("Receipt sign error", e);
        }
    }

    // ===== 검증 =====

    /** Map payload로 receipt 검증 + jti 1회성 소모 */
    public void verifyAndConsumeFromMap(String receiptJws, String expectedOnb, int expectedStep, Map<String,Object> payload)
            throws ParseException {
        String canon = ReceiptUtil.toCanonicalJson(payload);
        verifyAndConsumeFromJson(receiptJws, expectedOnb, expectedStep, canon);
    }

    /** JSON payload로 receipt 검증 + jti 1회성 소모 */
    public void verifyAndConsumeFromJson(String receiptJws, String expectedOnb, int expectedStep, String payloadJson)
            throws ParseException {
        SignedJWT jwt = parseAndVerify(receiptJws);
        JWTClaimsSet c = getClaimsNotExpired(jwt);

        // 기본 클레임 검사
        if (!Objects.equals("onboarding-receipt", c.getSubject()))
            throw forbidden("Bad subject");
        if (!Boolean.TRUE.equals(c.getBooleanClaim("rcpt")))
            throw forbidden("Not a receipt");

        String onb = stringClaim(c, "onb");
        int step = intClaim(c, "step");
        String hash = stringClaim(c, "payloadHash");

        if (!Objects.equals(expectedOnb, onb))
            throw forbidden("onb mismatch");
        if (expectedStep != step)
            throw forbidden("step mismatch");

        String actualHash = ReceiptUtil.sha256Base64UrlFromJson(payloadJson);
        if (!Objects.equals(hash, actualHash))
            throw forbidden("payload hash mismatch");

        // jti 1회성 소모(재사용 방지)
        String jti = c.getJWTID();
        boolean first = jtiCache.asMap().putIfAbsent("rcpt:" + jti, Boolean.TRUE) == null;
        if (!first) throw conflict("Receipt replay");
    }

    private SignedJWT parseAndVerify(String jws) {
        try {
            SignedJWT jwt = SignedJWT.parse(jws);
            if (!jwt.verify(verifier)) throw forbidden("Invalid signature");
            return jwt;
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw forbidden("Invalid receipt token");
        }
    }

    private JWTClaimsSet getClaimsNotExpired(SignedJWT jwt) {
        try {
            JWTClaimsSet c = jwt.getJWTClaimsSet();
            Date exp = c.getExpirationTime();
            if (exp == null || exp.toInstant().isBefore(Instant.now()))
                throw forbidden("Receipt expired");
            return c;
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw forbidden("Invalid receipt claims");
        }
    }

    private static String stringClaim(JWTClaimsSet c, String name) {
        Object v = c.getClaim(name);
        if (v == null) return null;
        return String.valueOf(v);
    }

    private static int intClaim(JWTClaimsSet c, String name) {
        Object v = c.getClaim(name);
        if (v instanceof Number) return ((Number) v).intValue();
        return Integer.parseInt(String.valueOf(v));
    }

    private static ResponseStatusException forbidden(String msg) {
        return new ResponseStatusException(HttpStatus.FORBIDDEN, msg);
    }
    private static ResponseStatusException conflict(String msg) {
        return new ResponseStatusException(HttpStatus.CONFLICT, msg);
    }
}
