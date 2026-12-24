package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.Account;
import com.joao.cyberaudit.repository.DomainRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Locale;

@Service
public class DomainProtectionService {

    private static final String OWNERSHIP_TOKEN_PREFIX = "cyberaudit-verify=";

    /** Teto do arquivo de verificação — o conteúdo esperado tem ~50 bytes. */
    private static final int MAX_VERIFICATION_BYTES = 4096;

    private final HttpClient client = ScannerHttp.newClientBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(ScannerHttp.CONNECT_TIMEOUT)
            .build();

    /**
     * Segredo do HMAC do token de posse. Cai para o jwt.secret quando não definido —
     * ambos são segredos de servidor com o mesmo ciclo de vida.
     */
    private final byte[] verificationSecret;

    private final DomainRepository domainRepository;

    public DomainProtectionService(
            @Value("${domain.verification-secret}") String secret,
            DomainRepository domainRepository) {
        this.verificationSecret = secret.getBytes(StandardCharsets.UTF_8);
        this.domainRepository   = domainRepository;
    }

    /** O que o arquivo publicado no host prova para uma conta. */
    public enum Posse {
        NENHUMA,
        /** Código de antes do BUG-42, igual para toda conta. Só vale na transição. */
        CODIGO_ANTIGO,
        CODIGO_DA_CONTA
    }

    /**
     * Confere se o arquivo publicado no host é EXATAMENTE o token desta conta para ele.
     *
     * O arquivo precisa ficar no ar para o scan ativo do dono funcionar. Quando o token
     * dependia só do host, o arquivo de um cliente provava a posse para qualquer conta (BUG-42).
     */
    public Posse provaDePosse(String host, Account account) {
        if (account == null || account.getId() == null || host == null || host.isBlank()) return Posse.NENHUMA;

        String publicado = arquivoPublicado(host);
        if (publicado == null) return Posse.NENHUMA;
        if (igual(publicado, generateVerificationToken(host, account))) return Posse.CODIGO_DA_CONTA;
        if (igual(publicado, codigoSemConta(host)) && aceitaCodigoAntigo(host, account)) return Posse.CODIGO_ANTIGO;
        return Posse.NENHUMA;
    }

    public boolean isOwnershipVerified(String host, Account account) {
        return provaDePosse(host, account) != Posse.NENHUMA;
    }

    /**
     * O código antigo vale só nos domínios que a conta verificou antes da mudança, para não
     * derrubar quem já tem o arquivo no ar. O domínio pai conta porque é ele que libera o
     * subdomínio em {@link PlanLimitService#checkActiveScan}.
     */
    private boolean aceitaCodigoAntigo(String host, Account account) {
        String alvo = semPorta(normalizeHost(host));
        String pai  = PlanLimitService.parentDomain(alvo);
        return domainRepository.findByAccountAndVerifiedTrueAndAccountBoundTokenIsNull(account).stream()
                .map(d -> semPorta(normalizeHost(d.getHost())))
                .anyMatch(h -> h.equals(alvo) || h.equals(pai));
    }

    private static String semPorta(String host) {
        return host.replaceFirst(":\\d+$", "");
    }

    /** Comparação em tempo constante — o token é um segredo por conta e domínio. */
    private static boolean igual(String a, String b) {
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Conteúdo de /.well-known/cyberaudit.txt no host, ou {@code null} se não veio um 200.
     *
     * O host passa pelo SsrfGuard: ele vem do usuário (/scan/verify-check) e sem isso
     * faria requisição de saída para qualquer destino.
     * Redirects não são seguidos de propósito — prova de posse tem que vir do próprio
     * host, não de onde ele apontar.
     *
     * O guard valida a URL MONTADA, não o parâmetro: é ela que o cliente conecta. Validar
     * o texto cru e conectar no que o {@code URI} extrai dele foi o BUG-05 — com porta,
     * espaço ou {@code x@}, os dois liam hosts diferentes.
     */
    String arquivoPublicado(String host) {
        try {
            String url = "https://" + normalizeHost(host) + "/.well-known/cyberaudit.txt";
            SsrfGuard.validate(url);

            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .GET()
                    .timeout(Duration.ofSeconds(5))
                    .header("User-Agent", "CyberAuditVerifier/1.0")
                    .build();

            HttpResponse<String> resp = client.send(
                    req, ScannerHttp.limitedString(MAX_VERIFICATION_BYTES));

            if (resp.statusCode() != 200 || resp.body() == null) return null;
            return resp.body().trim();

        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Token de posse: HMAC-SHA256(segredo do servidor, conta + host normalizado).
     *
     * A versão anterior derivava o token de UUID.nameUUIDFromBytes (MD5, sem segredo)
     * e a verificação só conferia o prefixo — qualquer conteúdo começando com
     * "cyberaudit-verify=" liberava scan ativo. Agora o valor é imprevisível sem o
     * segredo do servidor e a conferência é por igualdade exata.
     */
    public String generateVerificationToken(String host, Account account) {
        return OWNERSHIP_TOKEN_PREFIX + hmac("cyberaudit-conta:" + account.getId() + ":" + normalizeHost(host));
    }

    /** Token de antes do BUG-42. Não é mais entregue a ninguém, só conferido na transição. */
    String codigoSemConta(String host) {
        return OWNERSHIP_TOKEN_PREFIX + hmac("cyberaudit:" + normalizeHost(host));
    }

    private String hmac(String mensagem) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(verificationSecret, "HmacSHA256"));
            byte[] digest = mac.doFinal(mensagem.getBytes(StandardCharsets.UTF_8));
            // 32 hex chars (128 bits) — folgado contra adivinhação e curto para copiar/colar.
            return HexFormat.of().formatHex(digest).substring(0, 32);
        } catch (Exception e) {
            throw new IllegalStateException("Falha ao gerar token de verificação de domínio", e);
        }
    }

    private String normalizeHost(String host) {
        String normalized = host.trim().toLowerCase(Locale.ROOT);
        if (normalized.endsWith(".")) normalized = normalized.substring(0, normalized.length() - 1);
        return normalized;
    }
}
