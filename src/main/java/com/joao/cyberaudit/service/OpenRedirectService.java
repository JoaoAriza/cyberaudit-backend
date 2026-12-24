package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.OpenRedirectFinding;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.UnaryOperator;

@Service
public class OpenRedirectService {

    private static final String PROBE_DOMAIN = "https://open-redirect-probe.cyberaudit.io";

    private static final List<String> REDIRECT_PARAMS = List.of(
            "redirect", "redirect_to", "redirect_url",
            "url", "next", "return", "return_url",
            "returnTo", "goto", "destination",
            "continue", "target", "redir",
            "forward", "location", "link"
    );

    private static final List<String> PAYLOADS = List.of(
            PROBE_DOMAIN,
            "//open-redirect-probe.cyberaudit.io"
    );

    private final HttpClient client = ScannerHttp.newClientBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    /**
     * Testa redirecionamento aberto em dois lugares: na página do scan, com os parâmetros
     * que ela já tem na URL, e na raiz do site, com os nomes conhecidos.
     *
     * A página entra com dois endereços porque a que tem a falha costuma redirecionar já na
     * visita normal: {@code /ir?url=/inicio} termina em {@code /inicio}, e só o endereço
     * pedido ainda tem o parâmetro. BUG-39 do cyberaudit-qa.
     *
     * {@code null} = não verificado: nada foi achado e algum pedido ficou sem resposta.
     * Ver {@link Sondagem}.
     *
     * @param paginaPedida endereço que o scan recebeu
     * @param paginaAberta endereço de chegada, depois dos redirecionamentos
     */
    public List<OpenRedirectFinding> scan(String paginaPedida, String paginaAberta) {
        String base = extractBase(paginaAberta);
        if (base == null) return List.of();

        Sondagem<OpenRedirectFinding> sondagem = new Sondagem<>();
        Set<String> achados = new HashSet<>();

        for (String pagina : new LinkedHashSet<>(List.of(paginaPedida, paginaAberta))) {
            testaParametrosDaPagina(pagina, achados, sondagem);
        }
        for (String param : REDIRECT_PARAMS) {
            testa(base + "/", param, payload -> param + "=" + payload, achados, sondagem);
        }
        return sondagem.veredito();
    }

    /** Troca um parâmetro da URL por vez, e mantém os outros: a página pode depender deles. */
    private void testaParametrosDaPagina(String url, Set<String> achados,
                                         Sondagem<OpenRedirectFinding> sondagem) {
        String base = extractBase(url);
        if (base == null) return;

        URI    uri   = URI.create(url);
        String query = uri.getRawQuery();
        if (query == null) return;

        String   pagina = base + (uri.getRawPath().isEmpty() ? "/" : uri.getRawPath());
        String[] pares  = query.split("&");

        for (int i = 0; i < pares.length; i++) {
            String param = pares[i].split("=", 2)[0];
            if (param.isEmpty()) continue;

            int posicao = i;
            testa(pagina, param, payload -> {
                String[] trocados = pares.clone();
                trocados[posicao] = param + "=" + payload;
                return String.join("&", trocados);
            }, achados, sondagem);
        }
    }

    /**
     * Manda as cargas em um parâmetro de uma página, até uma redirecionar. O que já foi
     * achado não se repete: na raiz, o parâmetro da URL também está na lista conhecida.
     */
    private void testa(String pagina, String param, UnaryOperator<String> query,
                       Set<String> achados, Sondagem<OpenRedirectFinding> sondagem) {
        String chave = pagina + "?" + param.toLowerCase(Locale.ROOT);
        if (achados.contains(chave)) return;

        for (String payload : PAYLOADS) {
            OpenRedirectFinding finding =
                    probe(param, pagina + "?" + query.apply(encode(payload)), sondagem);
            if (finding != null) {
                sondagem.registra(finding);
                achados.add(chave);
                return;
            }
        }
    }

    private OpenRedirectFinding probe(String param, String testUrl, Sondagem<?> sondagem) {
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(testUrl))
                    .GET()
                    .timeout(Duration.ofSeconds(6))
                    .header("User-Agent", ScannerHttp.USER_AGENT)
                    .build();

            HttpResponse<Void> resp = client.send(req, HttpResponse.BodyHandlers.discarding());

            int status = resp.statusCode();
            if (status < 300 || status >= 400) return null;

            String location = resp.headers().firstValue("location").orElse("");
            if (location.isBlank()) return null;

            if (!isRedirectingToProbe(location)) return null;

            return new OpenRedirectFinding(param, testUrl, location, true, "HIGH");

        } catch (Exception e) {
            sondagem.falhou(e);
            return null;
        }
    }

    /**
     * Verifica se o HOST do Location header é o probe.
     * Evita falsos positivos onde o probe aparece como query param
     * (ex: Google OAuth redireciona para accounts.google.com?continue=<probe>).
     */
    private boolean isRedirectingToProbe(String location) {
        try {
            String normalized = location.startsWith("//")
                    ? "https:" + location
                    : location;

            String decoded = URLDecoder.decode(normalized, StandardCharsets.UTF_8);
            URI redirectUri = URI.create(decoded);
            String host = redirectUri.getHost();

            return host != null && (
                    host.equals("open-redirect-probe.cyberaudit.io") ||
                            host.endsWith(".open-redirect-probe.cyberaudit.io")
            );
        } catch (Exception e) {
            return location.startsWith("https://open-redirect-probe.cyberaudit.io") ||
                    location.startsWith("http://open-redirect-probe.cyberaudit.io")  ||
                    location.startsWith("//open-redirect-probe.cyberaudit.io");
        }
    }

    private String extractBase(String url) {
        try {
            URI uri  = URI.create(url);
            int port = uri.getPort();
            if (port > 0 && port != 80 && port != 443)
                return uri.getScheme() + "://" + uri.getHost() + ":" + port;
            return uri.getScheme() + "://" + uri.getHost();
        } catch (Exception e) {
            return null;
        }
    }

    private String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}