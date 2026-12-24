package com.joao.cyberaudit.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.joao.cyberaudit.config.LocaleConfig;
import com.joao.cyberaudit.model.CorsResult;
import com.joao.cyberaudit.model.SSLInfo;
import com.joao.cyberaudit.model.ScanResult;
import com.joao.cyberaudit.model.TlsDetails;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.context.support.ResourceBundleMessageSource;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * BUG-43 do cyberaudit-qa: cada parte do laudo tinha a própria regra de CORS.
 *
 * Um site com {@code Access-Control-Allow-Origin: *} e sem credenciais não perdia nota, mas
 * reprovava na conformidade, ganhava seção no PDF e saía com o texto "origem específica: *".
 * A regra é uma só, a da nota: aqui, as 16 combinações possíveis passam por todas as partes.
 */
class CorsVereditoUnicoTest {

    private static final String SONDA = "https://evil-probe.cyberaudit.io";

    private final MessageCatalog catalog = catalogoReal();

    private static MessageCatalog catalogoReal() {
        var fonte = new ResourceBundleMessageSource();
        fonte.setBasename("messages");
        fonte.setDefaultEncoding("UTF-8");
        fonte.setFallbackToSystemLocale(false);
        return new MessageCatalog(fonte);
    }

    @BeforeEach
    void fixaIdioma() {
        LocaleContextHolder.setLocale(LocaleConfig.PADRAO);
    }

    @AfterEach
    void limpaIdioma() {
        LocaleContextHolder.resetLocaleContext();
    }

    /** Todo valor de Allow-Origin que muda o veredito, com e sem credenciais e origem null. */
    static Stream<Arguments> combinacoes() {
        return Stream.of("NOT_SET", "https://app.exemplo.test", "*", SONDA).flatMap(acao ->
                Stream.of(false, true).flatMap(credenciais ->
                        Stream.of(false, true).map(origemNull -> {
                            boolean achado = acao.equals(SONDA) || (acao.equals("*") && credenciais) || origemNull;
                            return Arguments.of(acao, credenciais, origemNull, achado);
                        })));
    }

    private static CorsResult cors(String acao, boolean credenciais, boolean origemNull) {
        return new CorsResult(true, acao, acao.equals("*"), acao.equals(SONDA), credenciais, origemNull, "x");
    }

    @ParameterizedTest(name = "Allow-Origin {0}, credenciais {1}, null aceito {2}: achado {3}")
    @MethodSource("combinacoes")
    @DisplayName("nota, conformidade, PDF e laudo em texto dão o mesmo veredito")
    void mesmoVeredito(String acao, boolean credenciais, boolean origemNull, boolean achado) throws Exception {
        CorsResult cors = cors(acao, credenciais, origemNull);
        ScanResult laudo = Cenarios.completo().toBuilder().corsResult(cors).build();
        String pdf = textoDoPdf(laudo);
        String texto = new ReportService().generateReport(laudo);

        assertAll(
                () -> assertEquals(achado, notaAcusa(cors), "nota"),
                () -> assertEquals(achado, conformidadeAcusa(laudo), "conformidade"),
                () -> assertEquals(achado, pdf.contains("CORS ANALYSIS"), "PDF"),
                () -> assertEquals(achado, texto.contains("== CORS Analysis =="), "laudo em texto"));
    }

    private boolean notaAcusa(CorsResult cors) {
        return new ScoreService(catalog).calculate(
                new SSLInfo(true, true, "2030-01-01", 300, "Certificado válido", 365),
                new TlsDetails("TLSv1.3", "TLS_AES_256_GCM_SHA384", false, "OK"),
                Map.of(), true, true, false, false, false, false, List.of(),
                cors, List.of(), List.of(), false,
                List.of(), List.of(), true,
                List.of(), List.of(), null, null,
                List.of(), List.of(), List.of(), List.of(),
                List.of(), List.of(), List.of(), List.of(), List.of())
                .getIssues().stream().anyMatch(i -> i.getId().startsWith("CORS_"));
    }

    private boolean conformidadeAcusa(ScanResult laudo) {
        return new ComplianceMappingService(catalog).generate(laudo).getIsoItems().stream()
                .flatMap(i -> i.getFindings().stream())
                .anyMatch(f -> f.startsWith("CORS"));
    }

    private static String textoDoPdf(ScanResult laudo) throws Exception {
        try (PDDocument doc = PDDocument.load(new PdfReportService().generatePdf(laudo, ""))) {
            return new PDFTextStripper().getText(doc);
        }
    }

    // ── O texto do módulo ────────────────────────────────────────────────────

    /** O módulo inteiro, com o alvo respondendo sempre os mesmos headers. */
    private CorsResult analisa(Map<String, String> headers) throws Exception {
        HttpFetchService http = mock(HttpFetchService.class);
        when(http.fetchWithOrigin(anyString(), anyString())).thenReturn(headers);
        return new CorsAnalyzerService(http, catalog).analyze("https://alvo.test/");
    }

    @Test
    @DisplayName("'*' sem credenciais não é 'origem específica', nos dois idiomas")
    void asteriscoTemTextoProprio() throws Exception {
        Map<String, String> aberto = Map.of("access-control-allow-origin", "*");

        assertEquals("CORS aberto a qualquer origem (*), sem credenciais: outro site só lê o que já é público",
                analisa(aberto).getMessage());

        LocaleContextHolder.setLocale(Locale.ENGLISH);
        assertEquals("CORS open to any origin (*), without credentials: another site can only read what is already public",
                analisa(aberto).getMessage());
    }

    @Test
    @DisplayName("'*' com credenciais e origem fixa continuam com o texto de antes")
    void vizinhosNaoMudam() throws Exception {
        assertEquals("ACAO: * com ACAC: true — config inválida e insegura", analisa(Map.of(
                "access-control-allow-origin", "*", "access-control-allow-credentials", "true")).getMessage());
        assertEquals("CORS configurado para origem específica: https://app.exemplo.test", analisa(Map.of(
                "access-control-allow-origin", "https://app.exemplo.test")).getMessage());
    }

    @Test
    @DisplayName("o JSON do corsResult não ganha nem perde campo")
    void contratoDaApi() throws Exception {
        Map<?, ?> json = new ObjectMapper().convertValue(cors("*", false, false), Map.class);
        assertEquals(Set.of("tested", "allowOriginValue", "wildcardOrigin", "reflectsOrigin",
                "credentialsAllowed", "nullOriginAccepted", "message"), json.keySet());
        assertTrue(cors("*", false, false).isWildcardOrigin(), "o campo continua dizendo a verdade");
    }
}
