package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.ScanResult;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * O laudo em PDF não pode dizer "false", em verde, para a sonda que não teve resposta
 * (BUG-25 do cyberaudit-qa). É o documento que o cliente guarda.
 */
class PdfNaoVerificadoTest {

    @Test
    @DisplayName("XSS e erro de banco sem resposta saem como not verified")
    void semResposta() throws Exception {
        String secao = secaoAtiva(Map.of("DB_ERROR", "ERROR", "REFLECTED_XSS", "TIMEOUT"));

        assertTrue(secao.matches("(?s).*DB ERROR LEAKAGE\\s+not verified.*"), secao);
        assertTrue(secao.matches("(?s).*REFLECTED XSS SUSPECTED\\s+not verified.*"), secao);
    }

    @Test
    @DisplayName("controle: com resposta, continua o false de sempre")
    void comResposta() throws Exception {
        String secao = secaoAtiva(Map.of("DB_ERROR", "OK", "REFLECTED_XSS", "OK"));

        assertTrue(secao.matches("(?s).*DB ERROR LEAKAGE\\s+false.*"), secao);
        assertFalse(secao.contains("not verified"), secao);
    }

    private static String secaoAtiva(Map<String, String> estados) throws Exception {
        ScanResult r = Cenarios.completo().toBuilder()
                .inputSurfaceDetected(true)
                .dbErrorLeakageSuspected(false).reflectedXssSuspected(false)
                .moduleStatus(estados).build();
        try (PDDocument doc = PDDocument.load(new PdfReportService().generatePdf(r, ""))) {
            String texto = new PDFTextStripper().getText(doc);
            int inicio = texto.indexOf("ACTIVE CHECKS");
            assertTrue(inicio >= 0, texto);
            return texto.substring(inicio, Math.min(texto.length(), inicio + 400));
        }
    }
}
