package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.HttpMethodFinding;
import com.joao.cyberaudit.model.PortFinding;
import com.joao.cyberaudit.model.RiskLevel;
import com.joao.cyberaudit.model.ScanChange;
import com.joao.cyberaudit.model.ScanCheck;
import com.joao.cyberaudit.model.ScanResult;
import com.joao.cyberaudit.model.ScoreResult;
import com.joao.cyberaudit.model.SensitiveFileFinding;
import com.joao.cyberaudit.model.WafDetectionResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.context.support.ResourceBundleMessageSource;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Módulo sem veredito não gera mudança.
 *
 * O detector compara as listas dos dois scans, e módulo que não teve resposta traz lista
 * vazia. Sem olhar o {@code moduleStatus}, "não consegui testar o PUT" saía como
 * "melhorou: o PUT não é mais aceito", e voltava como piora no scan seguinte (BUG-25 do
 * cyberaudit-qa).
 */
class ScanChangeDetectorNaoVerificadoTest {

    private static final List<ScanCheck> COMPARADOS = List.of(
            ScanCheck.HTTP_METHODS, ScanCheck.PORT_SCAN, ScanCheck.SENSITIVE_FILES, ScanCheck.WAF);

    private final ScanChangeDetector detector = detector();

    private static ScanChangeDetector detector() {
        var source = new ResourceBundleMessageSource();
        source.setBasename("messages");
        source.setDefaultEncoding("UTF-8");
        source.setFallbackToSystemLocale(false);
        return new ScanChangeDetector(new MessageCatalog(source));
    }

    private static Map<String, String> estado(String valor) {
        Map<String, String> estados = new HashMap<>();
        COMPARADOS.forEach(c -> estados.put(c.name(), valor));
        return estados;
    }

    private static PortFinding porta3306() {
        PortFinding porta = new PortFinding();
        porta.setPort(3306);
        porta.setSeverity("HIGH");
        return porta;
    }

    private static ScanResult comAchados(Map<String, String> estados) {
        return ScanResult.builder()
                .score(new ScoreResult(70, RiskLevel.MEDIUM, List.of(), List.of()))
                .dangerousHttpMethods(List.of(new HttpMethodFinding("PUT", 200, true, "HIGH", "x")))
                .openPorts(List.of(porta3306()))
                .sensitiveFiles(List.of(new SensitiveFileFinding("/.env", 200, "EXPOSED", "x", "CRITICAL")))
                .wafDetectionResult(WafDetectionResult.builder().detected(true).provider("Cloudflare").build())
                .moduleStatus(estados)
                .build();
    }

    private static ScanResult vazio(Map<String, String> estados) {
        return ScanResult.builder()
                .score(new ScoreResult(70, RiskLevel.MEDIUM, List.of(), List.of()))
                .dangerousHttpMethods(List.of()).openPorts(List.of()).sensitiveFiles(List.of())
                .moduleStatus(estados)
                .build();
    }

    private List<String> categorias(ScanResult atual, ScanResult anterior) {
        return detector.detect(atual, anterior).stream().map(ScanChange::getCategory).sorted().toList();
    }

    @ParameterizedTest
    @ValueSource(strings = {"ERROR", "TIMEOUT"})
    @DisplayName("sem veredito agora: o que sumiu da lista não é melhora")
    void semVereditoAgora(String estado) {
        assertEquals(List.of(), categorias(vazio(estado(estado)), comAchados(estado("OK"))));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ERROR", "TIMEOUT"})
    @DisplayName("sem veredito no scan anterior: o que aparece agora não é piora")
    void semVereditoAntes(String estado) {
        assertEquals(List.of(), categorias(comAchados(estado("OK")), vazio(estado(estado))));
    }

    @Test
    @DisplayName("controle: com os dois verificados, as quatro mudanças aparecem")
    void verificadoNosDois() {
        List<String> todas = List.of("FILES", "HTTP METHODS", "PORTS", "WAF");
        assertEquals(todas, categorias(vazio(estado("OK")), comAchados(estado("OK"))));
        assertEquals(todas, categorias(comAchados(estado("OK")), vazio(estado("OK"))));
    }

    @Test
    @DisplayName("controle: scan antigo do histórico, sem moduleStatus, continua comparável")
    void historicoAntigo() {
        assertEquals(List.of("FILES", "HTTP METHODS", "PORTS", "WAF"),
                categorias(vazio(estado("OK")), comAchados(null)));
    }
}
