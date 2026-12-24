package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.OpenRedirectFinding;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * O open redirect é procurado na página pedida, e não só na raiz do site.
 *
 * Regressão do BUG-39 (cyberaudit-qa). Um {@code /ir?url=} que manda o visitante para
 * qualquer lugar só aparecia no laudo como SSRF, por engano. Sem o falso SSRF, ele
 * sumiria: este módulo só testava {@code /?param=}.
 */
class OpenRedirectPaginaPedidaTest {

    /** Caminho e parâmetros do pedido → {@code Location}, ou {@code null} para um 200. */
    private volatile BiFunction<String, Map<String, String>, String> site = (caminho, query) -> null;
    private volatile String caminhoQueCai;
    private HttpServer servidor;
    private String base;

    @BeforeEach
    void sobeAlvo() throws IOException {
        servidor = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        servidor.createContext("/", troca -> {
            URI uri = troca.getRequestURI();
            if (!uri.getPath().equals(caminhoQueCai)) {
                String destino = site.apply(uri.getPath(), parametros(uri.getRawQuery()));
                if (destino != null) troca.getResponseHeaders().set("Location", destino);
                troca.sendResponseHeaders(destino != null ? 302 : 200, -1);
            }
            troca.close();
        });
        servidor.start();
        base = "http://127.0.0.1:" + servidor.getAddress().getPort();
    }

    @AfterEach
    void derrubaAlvo() {
        servidor.stop(0);
    }

    private static Map<String, String> parametros(String query) {
        if (query == null) return Map.of();
        return Arrays.stream(query.split("&")).map(p -> p.split("=", 2))
                .collect(Collectors.toMap(p -> p[0],
                        p -> p.length > 1 ? URLDecoder.decode(p[1], StandardCharsets.UTF_8) : "",
                        (a, b) -> b));
    }

    private List<OpenRedirectFinding> scan(String pagina) {
        return new OpenRedirectService().scan(base + pagina, base + pagina);
    }

    private void esperaUm(List<OpenRedirectFinding> achados, String parametro, String inicioDaUrl) {
        assertEquals(1, achados.size(), () -> achados.stream().map(OpenRedirectFinding::getTestedUrl).toList().toString());
        assertEquals(parametro, achados.get(0).getParameter());
        assertEquals("HIGH", achados.get(0).getSeverity());
        assertTrue(achados.get(0).getTestedUrl().startsWith(base + inicioDaUrl), achados.get(0).getTestedUrl());
    }

    @Test
    @DisplayName("a página pedida redireciona para o valor do parâmetro: é achado")
    void paginaForaDaRaiz() {
        site = (caminho, query) -> caminho.equals("/ir") ? query.get("url") : null;
        esperaUm(scan("/ir?url=b"), "url", "/ir?url=");
    }

    @Test
    @DisplayName("vale qualquer parâmetro que a página já usa, mesmo fora da lista")
    void parametroForaDaLista() {
        site = (caminho, query) -> caminho.equals("/ir") ? query.get("para") : null;
        esperaUm(scan("/ir?para=b"), "para", "/ir?para=");
    }

    @Test
    @DisplayName("os outros parâmetros da página seguem no pedido")
    void mantemOsOutrosParametros() {
        site = (caminho, query) -> "7".equals(query.get("id")) && "pt".equals(query.get("lang"))
                ? query.get("url") : null;
        esperaUm(scan("/ir?id=7&url=b&lang=pt"), "url", "/ir?id=7&url=");
    }

    @Test
    @DisplayName("a página pedida já redireciona e o scan parou em outra: a pedida é testada")
    void paginaPedidaQueRedireciona() {
        site = (caminho, query) -> caminho.equals("/ir") ? query.get("url") : null;
        esperaUm(new OpenRedirectService().scan(base + "/ir?url=/inicio", base + "/inicio"),
                "url", "/ir?url=");
    }

    @Test
    @DisplayName("o scan parou em outra página com parâmetro: ela também é testada")
    void paginaOndeOScanParou() {
        site = (caminho, query) -> caminho.equals("/entrar") ? query.get("next") : null;
        esperaUm(new OpenRedirectService().scan(base + "/conta", base + "/entrar?next=conta"),
                "next", "/entrar?next=");
    }

    @Test
    @DisplayName("a raiz continua testada com os nomes conhecidos")
    void raizContinuaTestada() {
        site = (caminho, query) -> caminho.equals("/") ? query.get("redirect") : null;
        esperaUm(scan("/loja"), "redirect", "/?redirect=");
    }

    @Test
    @DisplayName("mesmo parâmetro na raiz sai uma vez só")
    void raizComParametroNaoRepete() {
        site = (caminho, query) -> query.get("redirect");
        esperaUm(scan("/?redirect=b"), "redirect", "/?redirect=");
        esperaUm(scan("?redirect=b"), "redirect", "/?redirect=");
    }

    @Test
    @DisplayName("guardar o endereço no next do login não é open redirect")
    void guardarNoNextNaoEAchado() {
        site = (caminho, query) -> query.containsKey("url") ? "/entrar?next=" + query.get("url") : null;
        assertEquals(List.of(), scan("/ir?url=b"));
    }

    @Test
    @DisplayName("a página pedida não responde: sem veredito, mesmo com a raiz respondendo")
    void paginaSemResposta() {
        caminhoQueCai = "/ir";
        assertNull(scan("/ir?url=b"));
    }
}
