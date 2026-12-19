package com.joao.cyberaudit.service;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * O que os pedidos de um módulo trouxeram: os achados, e se algum pedido ficou sem
 * resposta.
 *
 * Existe por causa do BUG-25 (cyberaudit-qa). Cada sonda tinha um {@code catch} que
 * devolvia o mesmo valor do "respondeu e não tem nada". O módulo saía {@code OK} e o
 * laudo afirmava ter verificado o que não verificou: um {@code /v3/api-docs} exposto
 * sumia do laudo quando demorava mais que o limite da sonda.
 *
 * A regra, decidida pelo dono em 2026-12-18:
 * <ul>
 *   <li>achou algo: os achados valem, mesmo com outro pedido sem resposta. Na tela, "não
 *       verificado" toma o lugar da contagem e esconderia o que foi achado;</li>
 *   <li>não achou nada e algum pedido ficou sem resposta: não há veredito;</li>
 *   <li>não achou nada e tudo respondeu: nada encontrado.</li>
 * </ul>
 *
 * Uma instância por scan, usada em uma thread só.
 */
final class Sondagem<T> {

    private final List<T> achados = new ArrayList<>();
    private boolean semResposta;

    /** Guarda o achado de uma sonda. {@code null} é "respondeu, e não é achado". */
    void registra(T achado) {
        if (achado != null) achados.add(achado);
    }

    boolean achou() {
        return !achados.isEmpty();
    }

    /** Um pedido ficou sem resposta. */
    void semResposta() {
        semResposta = true;
    }

    /** Anota a exceção de um pedido, se ela quer dizer que o alvo não respondeu. */
    void falhou(Exception e) {
        if (faltouResposta(e)) semResposta();
    }

    /** Os achados, ou {@code null} quando não há veredito ("não verificado"). */
    List<T> veredito() {
        return achados.isEmpty() && semResposta ? null : achados;
    }

    /**
     * A exceção quer dizer "o alvo não respondeu"?
     *
     * Só falha de rede (timeout, conexão recusada ou derrubada) e a interrupção do
     * módulo que estourou o tempo. Fica de fora, porque não diz nada sobre o alvo:
     * <ul>
     *   <li>o redirect que o {@link SsrfGuard} recusa: o alvo respondeu, com um 3xx;</li>
     *   <li>o pedido que nem saiu, porque o payload não forma uma URL válida.</li>
     * </ul>
     */
    static boolean faltouResposta(Exception e) {
        return e instanceof IOException || e instanceof InterruptedException;
    }
}
