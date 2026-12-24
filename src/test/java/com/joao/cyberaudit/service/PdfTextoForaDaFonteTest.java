package com.joao.cyberaudit.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.joao.cyberaudit.model.*;
import com.joao.cyberaudit.repository.AuditLogRepository;
import com.joao.cyberaudit.repository.ScanRecordRepository;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * BUG-44 do cyberaudit-qa: um sinal que a fonte do PDF não tem derrubava o laudo com erro 500.
 *
 * O título das seções de Host Header e de Path Traversal levava uma seta, e nenhum teste
 * desenhava essas seções. Pelo mesmo caminho caía o PDF de quem tivesse, por exemplo, um emoji
 * no nome da marca, ou de um alvo que devolvesse um caractere de controle na evidência.
 */
class PdfTextoForaDaFonteTest {

    /** Seta, aviso, emoji, cirílico, caracteres de controle e quebra de linha. */
    private static final String RUIM = " a→b ⚠ \uD83D\uDE80 Привет \u0000\u001B[0m\nfim";

    private static String texto(byte[] pdf) throws Exception {
        try (PDDocument doc = PDDocument.load(pdf)) {
            return new PDFTextStripper().getText(doc).replaceAll("\\s+", " ");
        }
    }

    private static String laudo(ScanResult r) throws Exception {
        return texto(new PdfReportService().generatePdf(r, ""));
    }

    // ── As seções ────────────────────────────────────────────────────────────

    @Test
    @DisplayName("achado de Host Header sai no PDF, com a seta escrita em texto")
    void hostHeader() throws Exception {
        String pdf = laudo(Cenarios.completo().toBuilder()
                .hostHeaderFindings(Cenarios.comTodasAsSecoes().getHostHeaderFindings()).build());
        assertTrue(pdf.contains("X-Forwarded-Host -> reflected in LOCATION"), pdf);
    }

    @Test
    @DisplayName("achado de Path Traversal sai no PDF, com a seta escrita em texto")
    void pathTraversal() throws Exception {
        String pdf = laudo(Cenarios.completo().toBuilder()
                .pathTraversal(Cenarios.comTodasAsSecoes().getPathTraversal()).build());
        assertTrue(pdf.contains("param: file -> /etc/passwd"), pdf);
    }

    /**
     * Lê os títulos no código para a guarda não envelhecer: uma seção nova que não entre no
     * {@link Cenarios#comTodasAsSecoes()} falha aqui, em vez de falhar no laudo do cliente.
     */
    @Test
    @DisplayName("toda seção que o PDF sabe desenhar é desenhada pelo cenário completo")
    void nenhumaSecaoFicaSemTeste() throws Exception {
        String codigo = Files.readString(Path.of("src/main/java/com/joao/cyberaudit/service/PdfReportService.java"));
        Matcher m = Pattern.compile("secHead\\([^;]*?\"([A-Z][A-Z /]+)").matcher(codigo);
        List<String> titulos = new ArrayList<>();
        while (m.find()) titulos.add(m.group(1).replaceAll("\\s+", " ").trim());
        assertTrue(titulos.size() > 20, "a busca pelos títulos deixou de funcionar: " + titulos);

        String pdf = laudo(Cenarios.comTodasAsSecoes());
        assertEquals(List.of(), titulos.stream().filter(t -> !pdf.contains(t)).toList(), "seções sem teste");
    }

    @Test
    @DisplayName("nenhum texto vindo do alvo derruba o PDF")
    void textoDoAlvo() throws Exception {
        String pdf = laudo(Cenarios.comTodasAsSecoes(RUIM));
        assertTrue(pdf.contains("root:x:0:0 a->b ! ?"), pdf);
    }

    // ── Marca, conta e catálogo ──────────────────────────────────────────────

    private static Account empresa(String marca) {
        return Account.builder().id(UUID.randomUUID()).type(AccountType.COMPANY).plan(Plan.ENTERPRISE)
                .displayName("Conta").brandReportName(marca).build();
    }

    @Test
    @DisplayName("nome da marca com sinal fora da fonte não derruba todo PDF da conta")
    void nomeDaMarca() throws Exception {
        String pdf = texto(new PdfReportService().generatePdf(Cenarios.completo(), "", empresa("Łódź → Привет 🚀")));
        assertTrue(pdf.contains("->"), pdf);
        assertTrue(pdf.contains("Powered by CyberAudit"), pdf);
    }

    @Test
    @DisplayName("nome da marca em português continua com os acentos")
    void acentosDaMarca() throws Exception {
        String pdf = texto(new PdfReportService().generatePdf(Cenarios.completo(), "", empresa("Segurança & Ação")));
        assertTrue(pdf.contains("SEGURANÇA & AÇÃO"), pdf);
    }

    @Test
    @DisplayName("seta e aviso do catálogo saem legíveis, e não como '?'")
    void sinaisDoCatalogo() throws Exception {
        ScanResult r = Cenarios.completo();
        r.getScore().setNotes(List.of("⚠ Resultado parcial — não concluíram: DNS"));
        r.getChanges().get(0).setDescription("Score caiu de 90 → 70 (-20 pontos)");
        String pdf = laudo(r);
        assertTrue(pdf.contains("Score caiu de 90 -> 70"), pdf);
        assertTrue(pdf.contains("! Resultado parcial"), pdf);
        assertFalse(pdf.contains("? Resultado parcial"), pdf);
    }

    @Test
    @DisplayName("relatório executivo: nome da conta com sinal fora da fonte não derruba o PDF")
    void relatorioExecutivo() throws Exception {
        ScanRecordRepository scans = mock(ScanRecordRepository.class, RETURNS_DEEP_STUBS);
        AuditLogRepository   logs  = mock(AuditLogRepository.class, RETURNS_DEEP_STUBS);
        when(scans.findLatestPerHostByAccount(any(), any())).thenReturn(List.of());
        when(scans.findByHostOrderByScannedAtDesc(any(), any())).thenReturn(List.of());
        Account conta = empresa(null);
        conta.setDisplayName("Ação → Привет 🚀");
        conta.setCompanyName("Łódź Ltda");

        byte[] pdf = assertDoesNotThrow(() -> new ExecutivePdfReportService(scans, logs, new ObjectMapper())
                .generate(conta, List.of(), ExecutivePdfReportService.ReportScope.DOMAINS, null, null));
        assertTrue(texto(pdf).contains("Ação ->"), texto(pdf));
    }
}
