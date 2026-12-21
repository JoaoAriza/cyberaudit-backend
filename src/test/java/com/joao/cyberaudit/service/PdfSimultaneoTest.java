package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.Account;
import com.joao.cyberaudit.model.AccountType;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Dois clientes baixando o laudo ao mesmo tempo (BUG-36, cyberaudit-qa).
 *
 * O gerador é um só para todo mundo e guarda o documento em campos da classe. Sem trava, um
 * pedido trocava o documento do outro no meio: quase sempre erro, às vezes um PDF com o dado
 * do outro cliente. Por isso cada laudo é aberto e lido, e não basta ele ter sido gerado.
 */
class PdfSimultaneoTest {

    private static final int LAUDOS_POR_CLIENTE = 50;

    private final PdfReportService service = new PdfReportService();

    /** Os laudos de um cliente, um atrás do outro, largando junto com o outro cliente. */
    private Callable<List<String>> laudosDe(String cliente, CyclicBarrier largada) {
        return () -> {
            var scan = Cenarios.completo().toBuilder().url("https://" + cliente + ".example/").build();
            var conta = Account.builder().type(AccountType.COMPANY).brandReportName(cliente).build();
            List<String> textos = new ArrayList<>();
            largada.await();
            for (int i = 0; i < LAUDOS_POR_CLIENTE; i++) {
                try (PDDocument doc = PDDocument.load(service.generatePdf(scan, "", conta))) {
                    textos.add(new PDFTextStripper().getText(doc).toLowerCase());
                }
            }
            return textos;
        };
    }

    @Test
    @DisplayName("cada cliente recebe o seu laudo inteiro, sem nada do outro")
    void laudosNaoSeMisturam() throws Exception {
        CyclicBarrier largada = new CyclicBarrier(2);
        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            Future<List<String>> alfa = pool.submit(laudosDe("clientealfa", largada));
            Future<List<String>> beta = pool.submit(laudosDe("clientebeta", largada));

            for (String texto : alfa.get()) soDe("clientealfa", "clientebeta", texto);
            for (String texto : beta.get()) soDe("clientebeta", "clientealfa", texto);
        }
    }

    private static void soDe(String dono, String outro, String texto) {
        assertTrue(texto.contains(dono), "o laudo perdeu o dado do próprio cliente");
        assertFalse(texto.contains(outro), "o laudo de " + dono + " saiu com dado de " + outro);
    }
}
