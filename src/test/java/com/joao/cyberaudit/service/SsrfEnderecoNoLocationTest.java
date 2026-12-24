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
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Redirecionar o visitante para o endereço enviado pelo scan não é SSRF.
 *
 * Regressão do BUG-39 (cyberaudit-qa), par do BUG-38 ({@link SsrfEnderecoRepetidoTest}).
 * Qualquer endereço interno no {@code Location} valia SSRF CRITICAL, até o que o próprio
 * scan tinha mandado. Um login que guarda o {@code next} saía assim no laudo.
 *
 * O alvo é um servidor HTTP em 127.0.0.1. O {@code Location} é montado com o valor que
 * chegou no parâmetro {@code url}.
 */
class SsrfEnderecoNoLocationTest {

    /** O que o site faz com a URL recebida. Em nenhum destes ele foi buscar o endereço. */
    enum SoDevolve {
        REDIRECIONA_O_VISITANTE(u -> u),
        GUARDA_NO_NEXT_DO_LOGIN(u -> "/entrar?next=" + u),
        GUARDA_ENTRE_OUTROS_PARAMETROS(u -> "/entrar?next=" + u + "&lang=pt"),
        ACRESCENTA_UMA_QUERY(u -> u + "?ticket=ST-1"),
        ACRESCENTA_UM_FRAGMENTO(u -> u + "#topo"),
        TROCA_PARA_HTTPS(u -> u.replace("http://", "https://")),
        TIRA_A_BARRA_FINAL(u -> u.replaceAll("/$", "")),
        POE_OUTRA_BARRA_NO_FIM(u -> u + "/"),
        FICA_SO_COM_O_HOST(u -> u.replaceAll("^(http://[^/:]+).*$", "$1/"));

        private final UnaryOperator<String> location;
        SoDevolve(UnaryOperator<String> location) { this.location = location; }
    }

    private volatile UnaryOperator<String> location = url -> null;
    private HttpServer servidor;
    private String base;

    @BeforeEach
    void sobeAlvo() throws IOException {
        servidor = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        servidor.createContext("/", troca -> {
            String valor = troca.getRequestURI().getRawQuery().replaceFirst("^.*?url=", "");
            String destino = location.apply(URLDecoder.decode(valor, StandardCharsets.UTF_8));
            if (destino != null) troca.getResponseHeaders().set("Location", destino);
            troca.sendResponseHeaders(destino != null ? 302 : 200, -1);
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
        return new SsrfService().scan(base + "/ir?url=b");
    }

    private void esperaRedirecionamentoInterno(String evidencia) {
        List<SsrfFinding> achados = scan();
        assertEquals(1, achados.size());
        assertEquals("INTERNAL_REDIRECT", achados.get(0).getIndicator());
        assertEquals("CRITICAL", achados.get(0).getSeverity());
        assertEquals(evidencia, achados.get(0).getEvidence());
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(SoDevolve.class)
    @DisplayName("o Location traz o endereço enviado: não é SSRF")
    void devolverOEnderecoNaoEAchado(SoDevolve site) {
        location = site.location;
        assertEquals(List.of(), scan());
    }

    // ── Endereço interno que o scan não mandou: continua sendo achado ─────────

    @Test
    @DisplayName("o servidor local respondeu com o login dele: é SSRF")
    void redirecionamentoDoServidorInterno() {
        location = url -> url.equals("http://127.0.0.1/") ? "http://127.0.0.1/login" : null;
        esperaRedirecionamentoInterno("Location: http://127.0.0.1/login");
    }

    @Test
    @DisplayName("mesmo host interno em outra porta: é SSRF")
    void outraPortaDoMesmoHost() {
        location = url -> url.equals("http://127.0.0.1/") ? "http://127.0.0.1:8080/" : null;
        esperaRedirecionamentoInterno("Location: http://127.0.0.1:8080/");
    }

    @Test
    @DisplayName("outro endereço da rede interna: é SSRF")
    void outroEnderecoInterno() {
        location = url -> url.equals("http://169.254.169.254/") ? "http://10.0.0.5/painel" : null;
        esperaRedirecionamentoInterno("Location: http://10.0.0.5/painel");
    }

    @Test
    @DisplayName("o endereço enviado não esconde outro que venha junto")
    void enderecoEnviadoNaoEscondeOOutro() {
        location = url -> url.equals("http://169.254.169.254/")
                ? "/sair?de=" + url + "&para=http://10.0.0.5/painel" : null;
        esperaRedirecionamentoInterno(
                "Location: /sair?de=http://169.254.169.254/&para=http://10.0.0.5/painel");
    }
}
