package net.hugmesh.owncastbff.live;

import net.hugmesh.commons.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;
import reactor.util.retry.Retry;

import java.net.ConnectException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;

/**
 * The one live broadcast this mesh can carry, sent by a browser.
 *
 * <p>A browser cannot speak RTMP, so the page records itself and posts the recording in
 * pieces of about a second. This class joins them into ONE long upload to the converter (an
 * ffmpeg that listens over HTTP and feeds the streaming server). The stream key lives with
 * the converter; neither the browser nor this service ever sees it.
 *
 * <p>The streaming server has a single channel, so a second member is refused while one is
 * on air. A broadcast ends when its owner stops it, when nothing arrived for
 * {@link #SILENCE}, or when the converter goes away.
 */
@Component
public class LiveBroadcastRelay {

    private static final Logger log = LoggerFactory.getLogger(LiveBroadcastRelay.class);

    /** A closed laptop must not hold the channel. */
    static final Duration SILENCE = Duration.ofSeconds(20);
    /** Pieces waiting for the converter; more means that it cannot keep up. */
    static final int WAITING = 30;
    private static final int CONNECT_TRIES = 10;
    private static final Duration CONNECT_AGAIN = Duration.ofMillis(500);

    private final WebClient web;
    private final String ingestUrl;
    private final Clock clock;
    private Broadcast onAir;

    @Autowired
    public LiveBroadcastRelay(@Value("${owncast.live.ingest-url:}") String ingestUrl) {
        this(ingestUrl, Clock.systemUTC());
    }

    LiveBroadcastRelay(String ingestUrl, Clock clock) {
        this.web = WebClient.create();
        this.ingestUrl = ingestUrl == null ? "" : ingestUrl.trim();
        this.clock = clock;
    }

    /** One member's broadcast; every field is guarded by the relay's lock. */
    private static final class Broadcast {
        private final String id = UUID.randomUUID().toString();
        private final String domain;
        private final String owner;
        private final Instant since;
        private final Sinks.Many<byte[]> pieces =
                Sinks.many().unicast().onBackpressureBuffer(new ArrayBlockingQueue<>(WAITING));
        private Instant heard;
        private long next;

        private Broadcast(String domain, String owner, Instant now) {
            this.domain = domain;
            this.owner = owner;
            this.since = now;
            this.heard = now;
        }

        private boolean belongsTo(String domain, String owner) {
            return this.domain.equals(domain) && this.owner.equals(owner);
        }
    }

    synchronized LiveBroadcastDto.Status status(String domain, String owner) {
        Broadcast b = current();
        boolean mine = b != null && b.belongsTo(domain, owner);
        return new LiveBroadcastDto.Status(!ingestUrl.isEmpty(), b != null, mine,
                mine ? b.id : null, b == null ? null : b.since);
    }

    /** Take the channel. The caller's own earlier broadcast (a reloaded page) is replaced. */
    synchronized LiveBroadcastDto.Status start(String domain, String owner) {
        if (ingestUrl.isEmpty()) {
            throw ApiException.serviceUnavailable("This mesh cannot take a stream from the browser yet: "
                    + "its converter is not set up.");
        }
        Broadcast b = current();
        if (b != null && !b.belongsTo(domain, owner)) {
            throw ApiException.conflict("Somebody else is live right now. Try again when they have finished.");
        }
        if (b != null) {
            end(b, "replaced by its owner");
        }
        Broadcast fresh = new Broadcast(domain, owner, clock.instant());
        onAir = fresh;
        web.post().uri(ingestUrl)
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                // Flushed one by one: a piece that waits for the next one is a second of delay.
                .body((request, context) -> request.writeAndFlushWith(fresh.pieces.asFlux()
                        .map(bytes -> Mono.just(request.bufferFactory().wrap(bytes)))))
                .exchangeToMono(response -> response.releaseBody())
                // The converter takes a moment to listen again after the last broadcast.
                .retryWhen(Retry.fixedDelay(CONNECT_TRIES, CONNECT_AGAIN)
                        .filter(e -> e.getCause() instanceof ConnectException))
                .subscribe(done -> { }, e -> lost(fresh, e), () -> lost(fresh, null));
        log.info("[owncast-live] {} went live in {}", owner, domain);
        return status(domain, owner);
    }

    /**
     * Pass one piece on. Pieces are numbered from 0 and must come in order: a gap would
     * break the recording for good. A repeat of the last one (its answer got lost) is fine.
     */
    synchronized void piece(String domain, String owner, String id, long number, byte[] bytes) {
        Broadcast b = own(domain, owner, id);
        b.heard = clock.instant();
        if (number == b.next - 1) {
            return;
        }
        if (number != b.next) {
            throw ApiException.conflict("A part of the stream is missing. Start again.");
        }
        if (b.pieces.tryEmitNext(bytes).isFailure()) {
            end(b, "the converter fell behind");
            throw ApiException.badGateway("The mesh could not keep up with your stream. Start again.");
        }
        b.next++;
    }

    /** End the caller's broadcast; nothing to end is fine too. */
    synchronized void stop(String domain, String owner, String id) {
        Broadcast b = current();
        if (b != null && b.belongsTo(domain, owner) && b.id.equals(id)) {
            end(b, "stopped by its owner");
        }
    }

    private Broadcast own(String domain, String owner, String id) {
        Broadcast b = current();
        if (b == null || !b.belongsTo(domain, owner) || !b.id.equals(id)) {
            throw new ApiException(HttpStatus.GONE, "This broadcast has ended.");
        }
        return b;
    }

    private Broadcast current() {
        if (onAir != null && onAir.heard.plus(SILENCE).isBefore(clock.instant())) {
            end(onAir, "nothing arrived for " + SILENCE.toSeconds() + " s");
        }
        return onAir;
    }

    /** Let what is waiting reach the converter, then close the upload. */
    private void end(Broadcast b, String why) {
        log.info("[owncast-live] {} went off air: {}", b.owner, why);
        b.pieces.tryEmitComplete();
        if (onAir == b) {
            onAir = null;
        }
    }

    private synchronized void lost(Broadcast b, Throwable error) {
        if (onAir == b) {
            end(b, "the converter closed the connection" + (error == null ? "" : ": " + error.getMessage()));
        }
    }
}
