package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.FormSurfaceResult;
import com.joao.cyberaudit.model.HttpFetchResult;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class HttpFetchService {

    // connectTimeout: tempo máximo para estabelecer a conexão TCP
    // Reduzido de 8s para 5s — se o servidor não responde em 5s, não vale esperar mais
    private final HttpClient clientFollow = ScannerHttp.newClientBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)  // redirects seguidos por ScannerHttp.sendFollowingSafely (revalida cada hop)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    private final HttpClient clientNoRedirect = ScannerHttp.newClientBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    // CSP via <meta http-equiv="Content-Security-Policy" content="...">. Duas ordens de
    // atributo. O delimitador do content é group(1), fechado por backreference \1, então o
    // valor (group(2)) pode conter o outro tipo de aspas — caso da CSP ('self', 'none').
    private static final Pattern META_CSP = Pattern.compile(
            "<meta[^>]+http-equiv\\s*=\\s*[\"']content-security-policy[\"'][^>]*content\\s*=\\s*([\"'])(.*?)\\1",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern META_CSP_CONTENT_FIRST = Pattern.compile(
            "<meta[^>]+content\\s*=\\s*([\"'])(.*?)\\1[^>]*http-equiv\\s*=\\s*[\"']content-security-policy[\"']",
            Pattern.CASE_INSENSITIVE);

    private final FormSurfaceService formSurfaceService;

    public HttpFetchService(FormSurfaceService formSurfaceService) {
        this.formSurfaceService = formSurfaceService;
    }

    public HttpFetchResult fetchHeaders(String url) {
        try {
            URI uri = URI.create(url);
            // GET (não HEAD): captura headers de segurança e Set-Cookie que alguns
            // servidores só enviam no GET, e lê o corpo para extrair a CSP via <meta>.
            return buildResult(sendGet(uri));

        } catch (Exception e) {
            return new HttpFetchResult(0, url, Map.of(), List.of(),
                    "Erro ao conectar: " + motivo(e), FormSurfaceResult.vazio(), semConexao(e));
        }
    }

    /**
     * Nada aceitou a conexão (ver {@link HttpFetchResult#isSemConexao()}). Percorre a
     * cadeia de causas: o HttpClient embrulha a falha de rede em outra exceção.
     */
    static boolean semConexao(Throwable e) {
        return naCadeia(e, java.net.http.HttpConnectTimeoutException.class,
                java.net.UnknownHostException.class,
                java.net.ConnectException.class,
                java.net.NoRouteToHostException.class,
                java.nio.channels.UnresolvedAddressException.class);
    }

    /**
     * O motivo da falha em texto. Era o {@code getMessage()} cru, que é nulo na falha de
     * conexão do HttpClient: a tela mostrava "Erro ao conectar: null" (BUG-16).
     *
     * Procura cada causa na cadeia inteira, da mais específica para a mais geral. O
     * HttpClient embrulha a falha de DNS numa {@code ConnectException}
     * ({@code UnresolvedAddressException} por dentro): parar na primeira exceção da cadeia
     * dizia "conexão recusada" para um domínio que nem existe.
     */
    static String motivo(Throwable e) {
        if (naCadeia(e, java.net.UnknownHostException.class,
                java.nio.channels.UnresolvedAddressException.class)) {
            return "o domínio não resolve no DNS";
        }
        if (naCadeia(e, java.net.http.HttpConnectTimeoutException.class)) {
            return "a conexão não abriu a tempo";
        }
        if (naCadeia(e, java.net.NoRouteToHostException.class)) return "sem rota até o host";
        if (naCadeia(e, java.net.ConnectException.class))       return "conexão recusada";
        if (naCadeia(e, java.net.http.HttpTimeoutException.class)) {
            return "o servidor aceitou a conexão, mas não respondeu a tempo";
        }
        if (naCadeia(e, javax.net.ssl.SSLException.class)) return "falha no TLS";
        return e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
    }

    /** Alguma exceção da cadeia de causas é de um dos tipos. */
    @SafeVarargs
    private static boolean naCadeia(Throwable e, Class<? extends Throwable>... tipos) {
        for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
            for (Class<? extends Throwable> tipo : tipos) {
                if (tipo.isInstance(t)) return true;
            }
        }
        return false;
    }

    /**
     * Headers da resposta a um pedido com {@code Origin}, com os nomes em minúsculas.
     *
     * Lança a falha de rede em vez de devolver um mapa vazio: vazio é "respondeu sem
     * headers de CORS", e o laudo dizia isso de um alvo que não respondeu (BUG-25 do
     * cyberaudit-qa).
     */
    public Map<String, String> fetchWithOrigin(String url, String origin)
            throws IOException, InterruptedException {
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .GET()
                    .timeout(Duration.ofSeconds(6))
                    .header("User-Agent", ScannerHttp.USER_AGENT)
                    .header("Origin", origin)
                    .build();

            HttpResponse<Void> resp = ScannerHttp.sendFollowingSameSite(clientFollow, req, HttpResponse.BodyHandlers.discarding());
            Map<String, String> normalized = new LinkedHashMap<>();
            resp.headers().map().forEach((k, v) -> {
                if (k != null && v != null && !v.isEmpty())
                    normalized.put(k.toLowerCase(Locale.ROOT), v.get(0));
            });
            return normalized;

        } catch (RuntimeException e) {
            return Map.of();   // redirect recusado pelo SsrfGuard: o alvo respondeu
        }
    }

    public boolean traceRedirectToHttps(String httpUrl) {
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(httpUrl))
                    .GET()
                    .timeout(Duration.ofSeconds(5))
                    .header("User-Agent", ScannerHttp.USER_AGENT)
                    .header("Accept", "*/*")
                    .build();

            HttpResponse<Void> resp = ScannerHttp.sendFollowingSafely(clientFollow, req, HttpResponse.BodyHandlers.discarding());
            return resp.uri().toString().startsWith("https://");

        } catch (java.net.ConnectException | java.net.http.HttpConnectTimeoutException e) {
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private HttpResponse<String> sendGet(URI uri) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(uri)
                .GET()
                .timeout(Duration.ofSeconds(8))
                .header("User-Agent", ScannerHttp.USER_AGENT)
                .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
                .build();
        return ScannerHttp.sendFollowingSafely(clientFollow, req, ScannerHttp.limitedString());
    }

    /** Visível no pacote para o teste montar a resposta sem rede. */
    HttpFetchResult buildResult(HttpResponse<String> resp) {
        int status = resp.statusCode();
        String finalUrl = resp.uri().toString();

        // Corpo lido UMA vez e reaproveitado: serve para a CSP via <meta> e para a
        // superfície de formulário. Antes era usado só para a CSP e descartado —
        // por isso o sinal de "a página coleta dado" sai sem requisição extra.
        String body = resp.body();

        Map<String, String> normalized = new LinkedHashMap<>();
        resp.headers().map().forEach((k, v) -> {
            if (k == null || v == null || v.isEmpty()) return;
            normalized.put(k.toLowerCase(Locale.ROOT), v.get(0));
        });

        // CSP via <meta http-equiv>: se não veio como header, extrai do HTML (equivalente
        // funcional do header para a maioria das diretivas; SPAs entregam a CSP assim).
        if (!normalized.containsKey("content-security-policy")) {
            String metaCsp = extractMetaCsp(body);
            if (metaCsp != null && !metaCsp.isBlank()) {
                normalized.put("content-security-policy", metaCsp.trim());
            }
        }

        List<String> rawSetCookies = resp.headers().allValues("set-cookie");
        if (rawSetCookies == null) rawSetCookies = Collections.emptyList();

        // Só resposta 2xx é a página. O corpo de um 403 de WAF, de um erro ou de um
        // desafio de bot é o do BLOQUEIO — às vezes um captcha com campo —, e ler os
        // campos dele diria o que o bloqueio coleta, não o que a página coleta.
        FormSurfaceResult superficie = (status >= 200 && status < 300)
                ? formSurfaceService.analyze(body, finalUrl)
                : FormSurfaceResult.vazio();

        return new HttpFetchResult(status, finalUrl, normalized, rawSetCookies, null, superficie, false);
    }

    /** Extrai a CSP de uma tag &lt;meta http-equiv="Content-Security-Policy"&gt; no HTML. */
    private String extractMetaCsp(String body) {
        if (body == null || body.isBlank()) return null;
        Matcher m = META_CSP.matcher(body);
        if (m.find()) return m.group(2);
        m = META_CSP_CONTENT_FIRST.matcher(body);
        if (m.find()) return m.group(2);
        return null;
    }

    private URI resolveRedirect(URI base, String location) {
        if (location.startsWith("//"))
            return URI.create(base.getScheme() + ":" + location);
        return base.resolve(location);
    }
}