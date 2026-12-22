/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef GALWEAR_DETENT_STATE_H
#define GALWEAR_DETENT_STATE_H

struct r800_detent_state {
    int last_sample;
    int last_sensor;
    int last_direction;
};

static inline int r800_detent_valid(int value)
{
    return value == 0 || value == 1 || value == 2 || value == 4;
}

static inline void r800_detent_reset(struct r800_detent_state *s, int sample)
{
    s->last_sample = r800_detent_valid(sample) ? sample : 0;
    s->last_sensor = s->last_sample;
    s->last_direction = 0;
}

/* Return a completed step only. Initial unknown direction is not guessed.
 * A return to the same sensor after leaving it reverses the last known
 * direction, following the historical R800 capture-based algorithm.
 */
static inline int r800_detent_update(struct r800_detent_state *s, int sample)
{
    int direction = 0;
    if (!r800_detent_valid(sample) || sample == s->last_sample)
        return 0;
    s->last_sample = sample;
    if (!sample)
        return 0;
    if (sample == s->last_sensor)
        direction = -s->last_direction;
    else if (s->last_sensor)
        direction = ((s->last_sensor == 1 && sample == 4) ||
                     (s->last_sensor == 2 && sample == 1) ||
                     (s->last_sensor == 4 && sample == 2)) ? -1 : 1;
    s->last_sensor = sample;
    if (direction)
        s->last_direction = direction;
    return direction;
}
#endif
