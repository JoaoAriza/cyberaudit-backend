package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.SsrfFinding;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@Service
public class SsrfService {

    /**
     * Parametros tipicamente usados para passar URLs para o servidor.
     * Conservador: evita params genericos como "id", "q", "search".
     */
    private static final Set<String> SSRF_PARAMS = Set.of(
            "url", "uri", "webhook", "callback", "redirect", "endpoint",
            "target", "src", "source", "dest", "destination", "link",
            "fetch", "proxy", "feed", "site", "open", "continue",
            "return", "next", "service", "api", "request", "path"
    );

    /**
     * Payloads em ordem de prioridade.
     * { url_payload, indicator_type }
     */
    private static final List<String[]> PAYLOADS = List.of(
            new String[]{ "http://169.254.169.254/latest/meta-data/",    "AWS_METADATA" },
            new String[]{ "http://169.254.169.254/latest/meta-data/iam/","AWS_METADATA" },
            new String[]{ "http://169.254.169.254/",                     "AWS_METADATA" },
            new String[]{ "http://metadata.google.internal/computeMetadata/v1/", "GCP_METADATA" },
            new String[]{ "http://169.254.169.254/computeMetadata/v1/",  "GCP_METADATA" },
            new String[]{ "http://127.0.0.1/",                           "ERROR_DISCLOSURE" },
            new String[]{ "http://127.0.0.1:22/",                        "ERROR_DISCLOSURE" },
            new String[]{ "http://127.0.0.1:25/",                        "ERROR_DISCLOSURE" },
            new String[]{ "http://localhost/",                            "ERROR_DISCLOSURE" },
            new String[]{ "http://[::1]/",                                "ERROR_DISCLOSURE" }
    );

    /** Cada carga e o padrão que a encontra na resposta. Ver {@link #semOEnderecoEnviado}. */
    private static final Map<String, Pattern> ENDERECO_NA_RESPOSTA = PAYLOADS.stream()
            .collect(Collectors.toMap(p -> p[0], p -> enderecoEmQualquerEscrita(p[0])));

    // ── Marcadores em dois níveis ────────────────────────────────────────────
    //
    // Eram listas únicas em que UM marcador bastava para um achado CRITICAL. Vários
    // deles casam por substring em texto comum: "ami-" casa com "Miami-Dade",
    // "placement/" com "/ad-placement/", "meta-data" com qualquer atributo assim,
    // "project-id" com o JSON de metade das APIs do mundo. Cada um sozinho valia
    // CRITICAL — é a mesma armadilha do `role="status"` que marcou um perfil do
    // GitHub como Actuator exposto.
    //
    // FORTE confirma sozinho: é nome de campo que só existe no serviço de metadados.
    // FRACO precisa de DOIS: um pode ser coincidência, dois juntos não são.

    /** Campos exclusivos do IMDS da AWS. */
    private static final List<String> AWS_STRONG = List.of(
            "security-credentials", "local-ipv4", "public-hostname",
            "ami-launch-index", "instance-identity", "iam/info"
    );
    private static final List<String> AWS_WEAK = List.of(
            "ami-", "instance-id", "placement/", "meta-data", "instance-type"
    );

    /** Campos exclusivos do metadata server do GCP. */
    private static final List<String> GCP_STRONG = List.of(
            "computemetadata", "google-compute", "service-accounts/default"
    );
    private static final List<String> GCP_WEAK = List.of(
            "project-id", "instance/", "service-accounts", "instance-id"
    );

    /**
     * Mensagens de erro que revelam tentativa de conexao interna.
     * Anti-FP: so conta se o erro menciona IPs/hosts internos especificos.
     */
    private static final List<String> ERROR_STRONG = List.of(
            "econnrefused", "dial tcp 127", "dial tcp ::1",
            "failed to connect to 127", "failed to connect to localhost",
            "java.net.connectexception", "connection timed out to 127",
            "220 smtp", "220-smtp"                   // banner de SMTP local
    );
    /**
     * Sozinhos não provam nada: "ssh-" casa com "ssh-keygen" em qualquer tutorial, e
     * "connection refused" aparece em toda documentação que fala de rede.
     */
    private static final List<String> ERROR_WEAK = List.of(
            "connection refused", "ssh-", "ssh_"
    );

    /**
     * Endereço interno no header Location. O grupo {@code endereco} vai do host até o fim do
     * caminho, sem o esquema e sem a query.
     */
    private static final Pattern INTERNAL_REDIRECT = Pattern.compile(
            "https?://(?<endereco>(?:127\\.0\\.0\\.1|localhost|::1|0\\.0\\.0\\.0|169\\.254\\.169\\.254" +
            "|10\\.\\d+\\.\\d+\\.\\d+|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d+\\.\\d+" +
            "|192\\.168\\.\\d+\\.\\d+)[^?#&;\\s]*)",
            Pattern.CASE_INSENSITIVE
    );

    private final HttpClient client = ScannerHttp.newClientBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)  // interceptar redirects manualmente
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    /**
     * Testa SSRF nos parametros URL-like da query string.
     * So executa em scan ativo quando ha surface de input.
     *
     * {@code null} = não verificado: nada foi achado e algum pedido ficou sem resposta.
     * Ver {@link Sondagem}.
     */
    public List<SsrfFinding> scan(String urlWithParams) {
        if (urlWithParams == null || !urlWithParams.contains("?")) return List.of();

        Sondagem<SsrfFinding> sondagem = new Sondagem<>();

        int q      = urlWithParams.indexOf('?');
        String base  = urlWithParams.substring(0, q);
        String query = urlWithParams.substring(q + 1);
        String[] pairs = query.split("&");

        for (String pair : pairs) {
            String[] kv  = pair.split("=", 2);
            String   key = kv[0].trim().toLowerCase(Locale.ROOT);
            if (!SSRF_PARAMS.contains(key)) continue;

            sondagem.registra(probeParam(base, query, kv[0], pairs, sondagem));
        }

        return sondagem.veredito();
    }

    private SsrfFinding probeParam(String base, String originalQuery,
                                    String paramName, String[] allPairs,
                                    Sondagem<?> sondagem) {
        for (String[] payloadEntry : PAYLOADS) {
            String payloadUrl  = payloadEntry[0];
            String indicator   = payloadEntry[1];

            String mutatedQuery = replaceParamValue(allPairs, paramName, payloadUrl);
            String url = base + "?" + mutatedQuery;

            try {
                HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                        .GET()
                        .timeout(Duration.ofSeconds(8))
                        .header("User-Agent", ScannerHttp.USER_AGENT)
                        .header("Accept", "text/html,application/json,*/*")
                        .build();

                HttpResponse<String> resp = client.send(req, ScannerHttp.limitedString());
                String body  = semOEnderecoEnviado(resp.body() == null ? "" : resp.body(), payloadUrl);
                String lower = body.toLowerCase(Locale.ROOT);

                // 1. Check for internal redirect
                String location = resp.headers().firstValue("location").orElse(null);
                if (location != null && levaAOutroEnderecoInterno(location, payloadUrl)) {
                    return SsrfFinding.builder()
                            .parameter(paramName)
                            .payload(payloadUrl)
                            .indicator("INTERNAL_REDIRECT")
                            .evidence("Location: " + truncate(location, 100))
                            .severity("CRITICAL")
                            .build();
                }

                // 2. Check for AWS metadata content
                if ("AWS_METADATA".equals(indicator)) {
                    String evidence = confirma(body, lower, AWS_STRONG, AWS_WEAK);
                    if (evidence != null) {
                        return SsrfFinding.builder()
                                .parameter(paramName)
                                .payload(payloadUrl)
                                .indicator("AWS_METADATA")
                                .evidence(evidence)
                                .severity("CRITICAL")
                                .build();
                    }
                }

                // 3. Check for GCP metadata content
                if ("GCP_METADATA".equals(indicator)) {
                    String evidence = confirma(body, lower, GCP_STRONG, GCP_WEAK);
                    if (evidence != null) {
                        return SsrfFinding.builder()
                                .parameter(paramName)
                                .payload(payloadUrl)
                                .indicator("GCP_METADATA")
                                .evidence(evidence)
                                .severity("CRITICAL")
                                .build();
                    }
                }

                // 4. Check for error-based disclosure
                if ("ERROR_DISCLOSURE".equals(indicator)) {
                    String evidence = confirma(body, lower, ERROR_STRONG, ERROR_WEAK);
                    if (evidence != null) {
                        return SsrfFinding.builder()
                                .parameter(paramName)
                                .payload(payloadUrl)
                                .indicator("ERROR_DISCLOSURE")
                                .evidence(evidence)
                                .severity("CRITICAL")
                                .build();
                    }
                }

            } catch (Exception e) {
                sondagem.falhou(e);
            }
        }
        return null;
    }

    /**
     * O Location traz um endereço interno que não é o que o scan enviou?
     *
     * Mandar o visitante para a URL recebida, ou guardá-la no {@code next} do login, devolve
     * o endereço enviado sem ninguém ter ido buscá-lo. BUG-39 do cyberaudit-qa. O primeiro
     * caso é open redirect, do {@link OpenRedirectService}.
     *
     * Conta como o mesmo endereço o que voltou igual ou só com o começo ({@code http://host/}
     * no lugar do caminho todo), sem ligar para a barra final. Um caminho ou uma porta a mais
     * não saiu do scan: é o servidor interno respondendo com o próprio {@code /login}, por
     * exemplo.
     */
    private static boolean levaAOutroEnderecoInterno(String location, String enviado) {
        String semEsquema = enviado.replaceFirst("^https?://", "");
        return INTERNAL_REDIRECT.matcher(location).results()
                .map(m -> m.group("endereco"))
                .anyMatch(endereco -> {
                    int fim = endereco.length();
                    while (endereco.charAt(fim - 1) == '/') fim--;
                    return !semEsquema.regionMatches(true, 0, endereco, 0, fim);
                });
    }

    /**
     * O corpo da resposta sem o endereço que o próprio scan enviou.
     *
     * Os marcadores provam que o servidor foi buscar o endereço. Mas a carga do GCP leva
     * {@code computeMetadata} no caminho, e a da AWS leva {@code meta-data}: numa página
     * que só repete a URL (canonical, campo escondido com o {@code next}), o scan achava o
     * texto que ele mesmo mandou e acusava SSRF CRITICAL. BUG-38 do cyberaudit-qa.
     *
     * Só o endereço completo sai. O caminho sozinho fica, porque a página de erro do
     * servidor de metadados do GCP cita {@code /computeMetadata/v1/}, e isso é prova.
     */
    private static String semOEnderecoEnviado(String body, String endereco) {
        return ENDERECO_NA_RESPOSTA.get(endereco).matcher(body).replaceAll(" ");
    }

    /**
     * Padrão que casa o endereço puro ou com a pontuação escrita de outro jeito: na URL
     * ({@code %2F}, {@code %252F}), em HTML ({@code &#x2F;}, {@code &#47;}) ou em JSON e
     * JavaScript (barra invertida antes, {@code \\u002F}, {@code \\x2F}). A barra final é
     * opcional: muito site a remove.
     */
    private static Pattern enderecoEmQualquerEscrita(String endereco) {
        StringBuilder regex = new StringBuilder();
        for (char c : endereco.toCharArray()) {
            if (Character.isLetterOrDigit(c)) {
                regex.append(c);
                continue;
            }
            String hex = String.format("%02x", (int) c);
            regex.append("(?:\\\\*").append(Pattern.quote(String.valueOf(c)))
                 .append("|%(?:25)*").append(hex)
                 .append("|&#x0*").append(hex).append(';')
                 .append("|&#0*").append((int) c).append(';')
                 .append("|\\\\+(?:u00|x)").append(hex)
                 .append(')');
        }
        if (endereco.endsWith("/")) regex.append('?');
        return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE);
    }

    /**
     * Verifica se o body contem algum dos marcadores.
     * Retorna snippet de evidencia ou null.
     */
    /**
     * Um marcador FORTE, ou dois FRACOS.
     *
     * A evidência é um trecho ao redor do marcador que decidiu, para o laudo mostrar o
     * que foi encontrado e não só afirmar que encontrou.
     *
     * @return trecho de evidência, ou null quando não há confirmação suficiente
     */
    String confirma(String body, String lower, List<String> fortes, List<String> fracos) {
        String forte = primeiroTrecho(body, lower, fortes);
        if (forte != null) return forte;

        List<String> achados = fracos.stream()
                .filter(m -> lower.contains(m.toLowerCase(Locale.ROOT)))
                .toList();
        if (achados.size() < 2) return null;

        return primeiroTrecho(body, lower, achados);
    }

    /** Trecho do corpo ao redor do primeiro marcador que casar. */
    private String primeiroTrecho(String body, String lower, List<String> markers) {
        for (String marker : markers) {
            int idx = lower.indexOf(marker.toLowerCase(Locale.ROOT));
            if (idx >= 0) {
                int start = Math.max(0, idx - 10);
                int end   = Math.min(body.length(), idx + 80);
                return body.substring(start, end).replaceAll("[\\r\\n\\t]+", " ").trim();
            }
        }
        return null;
    }

    private String replaceParamValue(String[] pairs, String targetKey, String newValue) {
        StringBuilder sb = new StringBuilder();
        for (String pair : pairs) {
            if (sb.length() > 0) sb.append('&');
            String[] kv = pair.split("=", 2);
            if (kv[0].equalsIgnoreCase(targetKey)) {
                sb.append(kv[0]).append('=')
                  .append(URLEncoder.encode(newValue, StandardCharsets.UTF_8));
            } else {
                sb.append(pair);
            }
        }
        return sb.toString();
    }

    private String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) + "..." : s;
    }
}
