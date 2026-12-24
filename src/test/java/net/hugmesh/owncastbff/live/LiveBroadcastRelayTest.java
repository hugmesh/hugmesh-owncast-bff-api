package net.hugmesh.owncastbff.live;

import com.sun.net.httpserver.HttpServer;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@link LiveBroadcastRelay} against a real HTTP listener standing in for the converter. */
class LiveBroadcastRelayTest {

    private static final class Watch extends Clock {
        private Instant now = Instant.parse("2026-12-24T12:00:00Z");
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    private final Watch clock = new Watch();
    private final BlockingQueue<String> heard = new LinkedBlockingQueue<>();
    private HttpServer converter;
    private LiveBroadcastRelay relay;

    @BeforeEach
    void setUp() throws IOException {
        converter = listener(0);
        relay = new LiveBroadcastRelay("http://127.0.0.1:" + converter.getAddress().getPort() + "/live", clock);
    }

    private HttpServer listener(int port) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/live", exchange -> {
            byte[] buffer = new byte[64];
            for (int n = exchange.getRequestBody().read(buffer); n >= 0; n = exchange.getRequestBody().read(buffer)) {
                heard.add(new String(buffer, 0, n));
            }
            heard.add("<end>");
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        return server;
    }

    @AfterEach
    void tearDown() {
        converter.stop(0);
    }

    private String next() throws InterruptedException {
        return heard.poll(8, TimeUnit.SECONDS);
    }

    private static void refused(HttpStatus status, Runnable call) {
        assertThatThrownBy(call::run).isInstanceOfSatisfying(ApiException.class,
                e -> assertThat(e.status()).isEqualTo(status));
    }

    @Test
    void eachPieceReachesTheConverterAtOnce_andStoppingClosesTheUpload() throws Exception {
        String id = relay.start("brandx", "alice").id();
        relay.piece("brandx", "alice", id, 0, "one".getBytes());
        assertThat(next()).isEqualTo("one");            // without waiting for the second piece
        relay.piece("brandx", "alice", id, 1, "two".getBytes());
        relay.piece("brandx", "alice", id, 1, "two".getBytes());   // a repeat is not sent twice
        assertThat(next()).isEqualTo("two");
        relay.stop("brandx", "alice", id);
        assertThat(next()).isEqualTo("<end>");
        assertThat(relay.status("brandx", "alice").live()).isFalse();
        refused(HttpStatus.GONE, () -> relay.piece("brandx", "alice", id, 2, new byte[1]));
    }

    @Test
    void oneBroadcastAtATime_andNobodyElseCanTouchIt() {
        String id = relay.start("brandx", "alice").id();
        LiveBroadcastDto.Status seen = relay.status("brandx", "bob");
        assertThat(seen.live()).isTrue();
        assertThat(seen.mine()).isFalse();
        assertThat(seen.id()).isNull();
        refused(HttpStatus.CONFLICT, () -> relay.start("brandx", "bob"));
        refused(HttpStatus.CONFLICT, () -> relay.start("brandy", "alice"));   // the same name in another brand
        refused(HttpStatus.GONE, () -> relay.piece("brandx", "bob", id, 0, new byte[1]));
        relay.stop("brandx", "bob", id);
        assertThat(relay.status("brandx", "alice").mine()).isTrue();
    }

    @Test
    void aReloadedPageTakesOverItsOwnBroadcast() {
        String first = relay.start("brandx", "alice").id();
        String second = relay.start("brandx", "alice").id();
        assertThat(second).isNotEqualTo(first);
        refused(HttpStatus.GONE, () -> relay.piece("brandx", "alice", first, 0, new byte[1]));
    }

    @Test
    void aGapIsRefused_andSilenceFreesTheChannel() {
        String id = relay.start("brandx", "alice").id();
        refused(HttpStatus.CONFLICT, () -> relay.piece("brandx", "alice", id, 1, new byte[1]));
        clock.now = clock.now.plus(LiveBroadcastRelay.SILENCE).plus(Duration.ofSeconds(1));
        assertThat(relay.start("brandx", "bob").mine()).isTrue();
    }

    @Test
    void aConverterThatStartsAMomentLaterStillGetsEverything() throws Exception {
        int port = converter.getAddress().getPort();
        converter.stop(0);
        String id = relay.start("brandx", "alice").id();
        relay.piece("brandx", "alice", id, 0, "early".getBytes());
        TimeUnit.MILLISECONDS.sleep(700);
        converter = listener(port);
        assertThat(next()).isEqualTo("early");
    }

    @Test
    void withoutAConverterItSaysSo() {
        LiveBroadcastRelay none = new LiveBroadcastRelay("", clock);
        assertThat(none.status("brandx", "alice").available()).isFalse();
        refused(HttpStatus.SERVICE_UNAVAILABLE, () -> none.start("brandx", "alice"));
    }
}
