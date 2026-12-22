#include <assert.h>
#include "../src/kernel/qpr2/detent_state.h"

int main(void)
{
    struct r800_detent_state a, b;
    r800_detent_reset(&a, 0);
    assert(r800_detent_update(&a, 1) == 0);
    assert(r800_detent_update(&a, 1) == 0);
    assert(r800_detent_update(&a, 0) == 0);
    assert(r800_detent_update(&a, 2) == 1);
    assert(r800_detent_update(&a, 0) == 0);
    assert(r800_detent_update(&a, 4) == 1);
    assert(r800_detent_update(&a, 0) == 0);
    assert(r800_detent_update(&a, 4) == -1);
    assert(r800_detent_update(&a, 0) == 0);
    assert(r800_detent_update(&a, 2) == -1);
    assert(r800_detent_update(&a, 3) == 0);
    assert(r800_detent_update(&a, -1) == 0);
    assert(r800_detent_update(&a, 2) == 0);
    r800_detent_reset(&b, 1);
    assert(r800_detent_update(&b, 0) == 0);
    assert(r800_detent_update(&b, 4) == -1);
    assert(a.last_direction == -1);
    assert(r800_detent_update(&a, 0) == 0);
    assert(r800_detent_update(&a, 2) == 1);
    assert(b.last_direction == -1);
    r800_detent_reset(&b, 7);
    assert(r800_detent_update(&b, 4) == 0);
    return 0;
}
