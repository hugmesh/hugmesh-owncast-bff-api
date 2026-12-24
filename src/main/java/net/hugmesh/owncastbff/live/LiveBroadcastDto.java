package net.hugmesh.owncastbff.live;

import java.time.Instant;

/** The JSON shapes of {@code /bff/owncast/user/broadcast}. */
public final class LiveBroadcastDto {

    private LiveBroadcastDto() {}

    /**
     * Whether going live from the browser works here, and what is on air.
     *
     * @param available this mesh has a converter to send a browser's picture to
     * @param live      somebody is on air
     * @param mine      it is the caller, in this or another tab
     * @param id        the caller's broadcast; null unless {@code mine}
     * @param since     when it started; null unless {@code live}
     */
    public record Status(boolean available, boolean live, boolean mine, String id, Instant since) {}
}
