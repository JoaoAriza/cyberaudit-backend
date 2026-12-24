package com.joao.cyberaudit.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.joao.cyberaudit.model.*;
import com.joao.cyberaudit.repository.AuditLogRepository;
import com.joao.cyberaudit.repository.ScanRecordRepository;
import org.apache.pdfbox.contentstream.PDFGraphicsStreamEngine;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.text.PDFTextStripper;
import org.apache.pdfbox.text.TextPosition;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.awt.geom.Point2D;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Verificacao de layout do laudo, medida no PDF gerado — nao no codigo.
 *
 * Sete invariantes, cada uma nascida de um defeito real que so aparecia lendo o
 * documento:
 *
 *  1. GRADE — duas reguas verticais: moldura (45..550) para borda de caixa,
 *     tabela e rodape; conteudo (53..542) para texto dentro de caixa. Antes eram
 *     cinco a esquerda e tres a direita.
 *  2. TEXTO SOBRE TEXTO — a nota de abertura dos CVEs subia por cima do titulo do
 *     primeiro CVE, e o rotulo SCORE encostava nos digitos de 20pt.
 *  3. LINHA CORTANDO TEXTO — a divisoria entre issues passava por dentro do
 *     titulo da issue seguinte, e o separador do breakdown riscava o Final score.
 *  4. FRASE INTEIRA — a linha ja quebrada perdia o que passava de 110 letras: o
 *     aviso saia "does NOT mean absence o..." (BUG-45, assim como as de baixo).
 *  5. ROTULO NA CAIXA — a caixa da gravidade ficava uma linha abaixo da palavra,
 *     e o CRITICAL branco sumia no fundo claro.
 *  6. TITULO COM CONTEUDO — o titulo da secao podia ser a ultima coisa da pagina.
 *  7. TEXTO LONGO — URL ou token sem espaco continua na linha de baixo, em vez de
 *     passar da margem.
 *
 * Nenhum desses defeitos estourava a margem, entao nenhuma verificacao de borda
 * pegava — so o olho de quem abria o arquivo.
 */
class PdfReportLayoutTest {

    private static final float M = 45f, PAD = 8f, PW = 595.28f;
    private static final float LX = M + PAD;
    private static final float RX = PW - M - PAD;
    private static final float TOLERANCIA = 0.6f;

    private record Caixa(int pag, float x0, float x1, float base, float topo, float fundo, String txt) {}
    private record Linha(int pag, float x0, float x1, float y) {}
    private record Ret(int pag, float x0, float x1, float y0, float y1) {}

    @Test
    @DisplayName("o laudo de scan mantem tudo na coluna de conteudo")
    void scanDentroDaGrade() throws Exception {
        assertNaGrade(laudo());
    }

    @Test
    @DisplayName("o relatorio executivo segue a mesma grade")
    void executivoDentroDaGrade() throws Exception {
        assertNaGrade(executivo());
    }

    @Test
    @DisplayName("nenhum texto e desenhado por cima de outro")
    void semTextoSobreposto() throws Exception {
        assertSemSobreposicao(laudo());
    }

    private void assertSemSobreposicao(byte[] pdf) throws Exception {
        List<Caixa> textos = textos(pdf);
        List<String> colisoes = new ArrayList<>();
        for (int i = 0; i < textos.size(); i++) {
            for (int j = i + 1; j < textos.size(); j++) {
                Caixa a = textos.get(i), b = textos.get(j);
                if (a.pag() != b.pag()) continue;
                boolean cruzaX = a.x0() < b.x1() - 0.5f && b.x0() < a.x1() - 0.5f;
                boolean cruzaY = a.fundo() < b.topo() - 0.5f && b.fundo() < a.topo() - 0.5f;
                if (cruzaX && cruzaY)
                    colisoes.add(String.format("p%d [%s] (%.1f) sobre [%s] (%.1f)",
                            a.pag(), corta(a.txt()), a.base(), corta(b.txt()), b.base()));
            }
        }
        assertTrue(colisoes.isEmpty(), "texto sobre texto:\n" + String.join("\n", colisoes));
    }

    @Test
    @DisplayName("nenhuma divisoria passa por dentro de um texto")
    void semLinhaCortandoTexto() throws Exception {
        byte[] pdf = laudo();
        List<Caixa> textos = textos(pdf);
        List<Linha> linhas = linhas(pdf);
        List<String> cortes = new ArrayList<>();
        for (Caixa c : textos) {
            for (Linha l : linhas) {
                if (l.pag() != c.pag()) continue;
                if (l.x0() < c.x1() - 0.5f && c.x0() < l.x1() - 0.5f
                        && l.y() > c.fundo() + 0.3f && l.y() < c.topo() - 0.3f)
                    cortes.add(String.format("p%d linha y=%.1f corta [%s]",
                            c.pag(), l.y(), corta(c.txt())));
            }
        }
        assertTrue(cortes.isEmpty(), "linha cortando texto:\n" + String.join("\n", cortes));
    }

    @Test
    @DisplayName("nenhuma frase perde o fim ao quebrar a linha")
    void frasesInteiras() throws Exception {
        List<Caixa> textos = textos(laudo());
        assertEquals(List.of(), textos.stream().map(Caixa::txt).filter(t -> t.endsWith("...")).toList());
        String tudo = junta(textos);
        assertTrue(tudo.contains("does NOT mean absence of risk."), tudo);
        assertTrue(tudo.contains("backported the fix without changing the version number."), tudo);
        assertTrue(tudo.contains("may be outside the store owner's control."), tudo);
    }

    @Test
    @DisplayName("todo rotulo de gravidade fica dentro da caixa colorida dele")
    void rotuloDentroDaCaixa() throws Exception {
        ScanResult r = Cenarios.comTodasAsSecoes();
        r.getScore().getIssues().get(0).setId("CVE_2024_3566");   // achado de CVE ganha o rotulo "CVE"
        byte[] pdf = new PdfReportService().generatePdf(r, "");
        List<Ret> caixas = retangulos(pdf).stream()
                .filter(c -> c.y1() - c.y0() >= 9 && c.y1() - c.y0() <= 16 && c.x1() - c.x0() < 120).toList();
        // Gravidade na coluna dos valores (risco de spoofing, no DNS) e texto comum, sem caixa.
        List<Caixa> rotulos = textos(pdf).stream()
                .filter(t -> t.txt().matches("CVSS [\\d.,]+")
                        || t.txt().matches("CRITICAL|HIGH|MEDIUM|LOW|CVE") && t.x0() < 150).toList();
        assertTrue(rotulos.size() >= 20, "a busca pelos rotulos deixou de funcionar: " + rotulos.size());
        assertTrue(rotulos.stream().anyMatch(t -> t.txt().equals("CVE")), "o rotulo CVE nao foi desenhado");

        List<String> fora = rotulos.stream().filter(t -> caixas.stream().noneMatch(c -> c.pag() == t.pag()
                        && c.x0() <= t.x0() && c.x1() >= t.x1() && c.y0() <= t.base() && c.y1() >= t.topo()))
                .map(t -> "p" + t.pag() + " y=" + t.base() + " [" + t.txt() + "]").toList();
        assertEquals(List.of(), fora, "rotulos fora da caixa");
    }

    @Test
    @DisplayName("nenhuma pagina termina em titulo de secao")
    void tituloNuncaSozinho() throws Exception {
        List<String> sozinhos = new ArrayList<>();
        int titulos = 0;
        for (byte[] pdf : laudosComQuebraEmTodoLugar()) {
            List<Caixa> textos = textos(pdf);
            for (Ret barra : retangulos(pdf)) {
                if (Math.abs(barra.y1() - barra.y0() - 18) > 0.1 || barra.x1() - barra.x0() < 400) continue;
                titulos++;
                boolean temConteudo = textos.stream().anyMatch(t ->
                        t.pag() == barra.pag() && t.base() < barra.y0() && !noRodape(t));
                if (!temConteudo) sozinhos.add("pagina " + barra.pag() + " y=" + barra.y0());
            }
        }
        assertTrue(titulos > 1000, "a busca pelos titulos deixou de funcionar: " + titulos);
        assertEquals(List.of(), sozinhos, "titulo na ultima linha da pagina");
    }

    @Test
    @DisplayName("nenhum conteudo invade o rodape, onde quer que a pagina quebre")
    void nadaNoRodape() throws Exception {
        List<String> invasores = new ArrayList<>();
        for (byte[] pdf : laudosComQuebraEmTodoLugar())
            for (Caixa t : textos(pdf))
                if (t.base() < 45 && !noRodape(t)) invasores.add("p" + t.pag() + " y=" + t.base() + " [" + corta(t.txt()) + "]");
        assertEquals(List.of(), invasores);
    }

    @Test
    @DisplayName("o titulo vem antes do texto de abertura da secao")
    void tituloAntesDoTexto() throws Exception {
        List<String> textos = textos(laudo()).stream().map(Caixa::txt).toList();
        Map.of("CVE CORRELATION", "Potential: correlation",
               "SECURITY HEADERS", "Served on the VTEX platform",
               "NETWORK EXPOSURE", "Ports typical of shared hosting",
               "SCORE BREAKDOWN", "Starting score: 100").forEach((titulo, abertura) -> {
            int i = 0;
            while (i < textos.size() && !textos.get(i).startsWith(titulo)) i++;
            assertTrue(i + 1 < textos.size() && textos.get(i + 1).startsWith(abertura), titulo + ": " + textos);
        });
    }

    /** Linhas a mais empurram as secoes, para a quebra de pagina cair em todo lugar possivel. */
    private static List<byte[]> laudosComQuebraEmTodoLugar() {
        List<byte[]> out = new ArrayList<>();
        String longa = "http://alvo.test/busca?q=" + "abcdefghij".repeat(60);   // passa do limite, 7 linhas
        for (ScanResult base : List.of(Cenarios.comTodasAsSecoes(), comUrl(longa)))
            for (int extras = 0; extras < 50; extras++) {
                Map<String, String> headers = new LinkedHashMap<>();
                for (int i = 0; i < extras; i++) headers.put("x-extra-" + i, "MISSING");
                headers.put("x-frame-options", "MISSING");
                out.add(new PdfReportService().generatePdf(base.toBuilder().headers(headers).build(), ""));
            }
        return out;
    }

    private static boolean noRodape(Caixa t) {
        return t.txt().contains("Confidential") || t.txt().startsWith("Page ");
    }

    @Test
    @DisplayName("URL longa aparece inteira, dentro da margem e sem cobrir nada")
    void textoLongoSemEspaco() throws Exception {
        String longa = "http://alvo.test/busca?q=" + "abcdefghij".repeat(28) + "FIM";
        ScanResult r = comUrl(longa);
        byte[] pdf = new PdfReportService().generatePdf(r, "");
        assertNaGrade(pdf);
        assertSemSobreposicao(pdf);
        String tudo = textos(pdf).stream().map(Caixa::txt)
                .filter(t -> t.length() > 8 && longa.contains(t)).collect(Collectors.joining());
        assertEquals(3, tudo.split(java.util.regex.Pattern.quote(longa), -1).length - 1,
                "esperada na capa, no teste e no destino do open redirect");
    }

    @Test
    @DisplayName("texto sem espaco grande demais e cortado, e nao sai da pagina")
    void textoSemFim() throws Exception {
        byte[] pdf = new PdfReportService().generatePdf(comUrl("http://alvo.test/?q=" + "a".repeat(6000)), "");
        assertNaGrade(pdf);
        assertSemSobreposicao(pdf);
        assertEquals(List.of(), textos(pdf).stream().filter(t -> t.base() < 45 && !noRodape(t))
                .map(Caixa::txt).toList(), "texto em cima do rodape ou fora da pagina");
    }

    private static ScanResult comUrl(String url) {
        ScanResult r = Cenarios.comTodasAsSecoes();
        r.getOpenRedirectFindings().get(0).setTestedUrl(url);
        r.getOpenRedirectFindings().get(0).setRedirectedTo(url);
        return r.toBuilder().url(url).finalUrl(url).build();
    }

    private static String junta(List<Caixa> textos) {
        return textos.stream().map(Caixa::txt).collect(Collectors.joining(" "));
    }

    private byte[] laudo() throws Exception {
        return new PdfReportService().generatePdf(Cenarios.comTodasAsSecoes(), "");
    }

    private byte[] executivo() {
        ScanRecordRepository scans = mock(ScanRecordRepository.class, RETURNS_DEEP_STUBS);
        AuditLogRepository   logs  = mock(AuditLogRepository.class, RETURNS_DEEP_STUBS);
        when(scans.findLatestPerHostByAccount(any(), any())).thenReturn(List.of());
        when(scans.findByHostOrderByScannedAtDesc(any(), any())).thenReturn(List.of());

        Account conta = Account.builder()
                .id(UUID.randomUUID())
                .type(AccountType.COMPANY)
                .plan(Plan.ENTERPRISE)
                .displayName("Conta de Teste com Nome Longo")
                .companyName("Empresa Exemplo Ltda")
                .build();
        Domain dominio = Domain.builder()
                .id(UUID.randomUUID())
                .host("um-host-bastante-comprido.exemplo.com.br")
                .verified(true)
                .build();

        return new ExecutivePdfReportService(scans, logs, new ObjectMapper())
                .generate(conta, List.of(dominio),
                        ExecutivePdfReportService.ReportScope.DOMAINS, null, null);
    }

    private void assertNaGrade(byte[] pdf) throws Exception {
        List<String> fora = new ArrayList<>();
        for (Caixa c : textos(pdf)) {
            // Texto que rotula um elemento de largura cheia acompanha a MOLDURA,
            // porque a borda de referencia dele e a do proprio elemento.
            boolean naMoldura = c.txt().contains("Confidential")
                    || c.txt().startsWith("Page ")
                    || c.txt().startsWith("SEVERITY DISTRIBUTION");
            float limEsq = naMoldura ? M      : LX;
            float limDir = naMoldura ? PW - M : RX;
            if (c.x0() < limEsq - TOLERANCIA || c.x1() > limDir + TOLERANCIA)
                fora.add(String.format("x0=%.1f x1=%.1f (esperado %.1f..%.1f) [%s]",
                        c.x0(), c.x1(), limEsq, limDir, corta(c.txt())));
        }
        assertTrue(fora.isEmpty(), "texto fora da grade:\n" + String.join("\n", fora));
    }

    private List<Caixa> textos(byte[] pdf) throws Exception {
        List<Caixa> out = new ArrayList<>();
        try (PDDocument doc = PDDocument.load(pdf)) {
            final float ph = doc.getPage(0).getMediaBox().getHeight();
            PDFTextStripper st = new PDFTextStripper() {
                @Override protected void writeString(String t, List<TextPosition> pos) {
                    if (pos.isEmpty() || t.isBlank()) return;
                    TextPosition a = pos.get(0), z = pos.get(pos.size() - 1);
                    float size = a.getFontSizeInPt();
                    float base = ph - a.getYDirAdj();
                    out.add(new Caixa(getCurrentPageNo(), a.getXDirAdj(),
                            z.getXDirAdj() + z.getWidthDirAdj(), base,
                            base + size * 0.72f, base - size * 0.22f, t.trim()));
                }
            };
            st.setSortByPosition(true);
            st.getText(doc);
        }
        return out;
    }

    /** Divisorias: retangulos preenchidos de ate 1,2pt de altura. */
    private List<Linha> linhas(byte[] pdf) throws Exception {
        return retangulos(pdf).stream().filter(r -> r.y1() - r.y0() <= 1.2)
                .map(r -> new Linha(r.pag(), r.x0(), r.x1(), r.y0())).toList();
    }

    private List<Ret> retangulos(byte[] pdf) throws Exception {
        List<Ret> out = new ArrayList<>();
        try (PDDocument doc = PDDocument.load(pdf)) {
            for (int p = 0; p < doc.getNumberOfPages(); p++) {
                PDPage page = doc.getPage(p);
                final int pn = p + 1;
                new PDFGraphicsStreamEngine(page) {
                    private final List<Point2D> pts = new ArrayList<>();
                    @Override public void appendRectangle(Point2D a, Point2D b, Point2D c, Point2D d) {
                        pts.clear(); pts.add(a); pts.add(b); pts.add(c); pts.add(d);
                    }
                    @Override public void fillPath(int w) {
                        if (pts.size() != 4) return;
                        double x0=Double.MAX_VALUE,x1=-Double.MAX_VALUE,y0=Double.MAX_VALUE,y1=-Double.MAX_VALUE;
                        for (Point2D q : pts) { x0=Math.min(x0,q.getX()); x1=Math.max(x1,q.getX());
                                                y0=Math.min(y0,q.getY()); y1=Math.max(y1,q.getY()); }
                        out.add(new Ret(pn,(float)x0,(float)x1,(float)y0,(float)y1));
                        pts.clear();
                    }
                    @Override public void drawImage(org.apache.pdfbox.pdmodel.graphics.image.PDImage i) {}
                    @Override public void clip(int w) {}
                    @Override public void moveTo(float x, float y) {}
                    @Override public void lineTo(float x, float y) {}
                    @Override public Point2D getCurrentPoint() { return new Point2D.Float(); }
                    @Override public void closePath() {}
                    @Override public void endPath() { pts.clear(); }
                    @Override public void strokePath() { pts.clear(); }
                    @Override public void fillAndStrokePath(int w) { fillPath(w); }
                    @Override public void shadingFill(org.apache.pdfbox.cos.COSName n) {}
                    @Override public void curveTo(float a,float b,float c,float d,float e,float g) {}
                }.processPage(page);
            }
        }
        return out;
    }

    private static String corta(String s) { return s.length() > 40 ? s.substring(0, 40) + "..." : s; }
}
