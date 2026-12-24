package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.SsrfFinding;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Página que só repete o endereço enviado pelo scan não é SSRF.
 *
 * Regressão do BUG-38 (cyberaudit-qa). A carga do GCP leva {@code computeMetadata} no
 * caminho, e esse mesmo texto confirmava o achado sozinho. Um site que escreve a própria
 * URL no {@code canonical}, ou guarda o {@code next} num campo escondido, saía no laudo
 * com SSRF CRITICAL.
 *
 * O alvo é um servidor HTTP em 127.0.0.1. O corpo da resposta é montado com o valor que
 * chegou no parâmetro {@code url}.
 */
class SsrfEnderecoRepetidoTest {

    /** Como um site escreve de volta a URL que recebeu. Entra a URL limpa. */
    enum Escrita {
        PURA(u -> u),
        CODIFICADA(Escrita::codifica),
        CODIFICADA_EM_MINUSCULAS(u -> codifica(u).replace("%3A", "%3a").replace("%2F", "%2f")),
        CODIFICADA_DUAS_VEZES(u -> codifica(codifica(u))),
        SO_AS_BARRAS_CODIFICADAS(u -> u.replace("/", "%2F")),
        ENTIDADE_HTML_HEXADECIMAL(u -> u.replace("/", "&#x2F;").replace(":", "&#x3A;")),
        ENTIDADE_HTML_DECIMAL(u -> u.replace("/", "&#47;").replace(":", "&#58;")),
        JSON_COM_BARRA_ESCAPADA(u -> u.replace("/", "\\/")),
        JAVASCRIPT_UNICODE(u -> u.replace("/", "\\u002F").replace(":", "\\u003A")),
        JAVASCRIPT_HEXADECIMAL(u -> u.replace("/", "\\x2F").replace(":", "\\x3A")),
        SEM_A_BARRA_FINAL(u -> u.replaceAll("/$", "")),
        EM_MAIUSCULAS(u -> u.toUpperCase(Locale.ROOT));

        private final UnaryOperator<String> escreve;
        Escrita(UnaryOperator<String> escreve) { this.escreve = escreve; }

        private static String codifica(String u) {
            return URLEncoder.encode(u, StandardCharsets.UTF_8);
        }
    }

    private volatile UnaryOperator<String> pagina = url -> "";
    private HttpServer servidor;
    private String base;

    @BeforeEach
    void sobeAlvo() throws IOException {
        servidor = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        servidor.createContext("/", troca -> {
            String valor = troca.getRequestURI().getRawQuery().replaceFirst("^.*?url=", "");
            byte[] corpo = pagina.apply(URLDecoder.decode(valor, StandardCharsets.UTF_8))
                    .getBytes(StandardCharsets.UTF_8);
            troca.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            troca.sendResponseHeaders(200, corpo.length);
            troca.getResponseBody().write(corpo);
            troca.close();
        });
        servidor.start();
        base = "http://127.0.0.1:" + servidor.getAddress().getPort();
    }

    @AfterEach
    void derrubaAlvo() {
        servidor.stop(0);
    }

    private List<SsrfFinding> scan() {
        return new SsrfService().scan(base + "/?url=b");
    }

    private SsrfFinding unicoAchado() {
        List<SsrfFinding> achados = scan();
        assertEquals(1, achados.size());
        return achados.get(0);
    }

    // ── Não é achado ─────────────────────────────────────────────────────────

    @ParameterizedTest(name = "{0}")
    @EnumSource(Escrita.class)
    @DisplayName("a página repete o endereço enviado: não é SSRF")
    void repetirOEnderecoNaoEAchado(Escrita escrita) {
        pagina = url -> "<html><head><link rel=\"canonical\" href=\"https://site.test/?url="
                + escrita.escreve.apply(url) + "\"></head><body>ok</body></html>";

        assertEquals(List.of(), scan());
    }

    @Test
    @DisplayName("o endereço repetido não conta como um dos dois marcadores fracos")
    void enderecoRepetidoNaoSomaComMarcadorFraco() {
        // "meta-data" vinha do endereço enviado; "placement/" é uma rota de anúncio.
        pagina = url -> "<input type=\"hidden\" name=\"next\" value=\"" + url + "\">"
                + "<a href=\"/ad-placement/policy\">Regras</a>";

        assertEquals(List.of(), scan());
    }

    // ── Continua sendo achado ────────────────────────────────────────────────

    @Test
    @DisplayName("a página repete o endereço e traz os metadados da AWS: é SSRF")
    void metadadosDaAwsComEnderecoRepetido() {
        pagina = url -> "<h1>Prévia de " + url + "</h1><pre>"
                + (url.endsWith("/latest/meta-data/") ? "ami-id\nlocal-ipv4\npublic-hostname" : "") + "</pre>";

        SsrfFinding achado = unicoAchado();
        assertEquals("AWS_METADATA", achado.getIndicator());
        assertTrue(achado.getEvidence().contains("local-ipv4"), achado.getEvidence());
    }

    @Test
    @DisplayName("a recusa do servidor de metadados do GCP continua sendo SSRF")
    void recusaDoGcpContinuaAchado() {
        // Sem o header Metadata-Flavor o GCP recusa, e a página de erro cita só o caminho.
        // Quem escreveu isso foi o servidor de metadados: a aplicação chegou até ele.
        pagina = url -> url.contains("metadata.google.internal")
                ? "Your client does not have permission to get URL <code>/computeMetadata/v1/</code> from this server."
                : "ok";

        assertEquals("GCP_METADATA", unicoAchado().getIndicator());
    }

    @Test
    @DisplayName("erro de conexão interna que cita o endereço continua sendo SSRF")
    void erroDeConexaoContinuaAchado() {
        pagina = url -> url.equals("http://127.0.0.1/")
                ? "Get \"" + url + "\": dial tcp 127.0.0.1:80: connect: connection refused"
                : "ok";

        SsrfFinding achado = unicoAchado();
        assertEquals("ERROR_DISCLOSURE", achado.getIndicator());
        assertTrue(achado.getEvidence().contains("dial tcp 127.0.0.1:80"), achado.getEvidence());
    }
}
