// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * R800 rotary bezel, derived from the historical Samsung Hall sensor driver
 * (Copyright 2013 Samsung Electronics; Joong-Mock Shin, Taeheon Kim,
 * Sangmin Lee). The legacy board uses three active-low Hall inputs.
 * Experimental: no hardware validation or suspend wake support yet.
 */
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/of.h>
#include <linux/of_gpio.h>
#include <linux/gpio.h>
#include <linux/interrupt.h>
#include <linux/input.h>
#include <linux/mutex.h>
#include <linux/pinctrl/consumer.h>
#include <linux/regulator/consumer.h>
#include <linux/slab.h>
#include "detent_state.h"

struct r800_detent {
    struct input_dev *input;
    struct mutex lock;
    struct r800_detent_state state;
    int gpio[3];
    bool ready;
};

static int hall_sample(struct r800_detent *d)
{
    int i, level, sample = 0;
    for (i = 0; i < 3; i++) {
        level = gpio_get_value_cansleep(d->gpio[i]);
        if (level < 0)
            return level;
        if (!level)
            sample |= 1 << i;
    }
    return sample;
}

static irqreturn_t hall_sensor_detect_handler(int irq, void *data)
{
    struct r800_detent *d = data;
    int sample, step;
    mutex_lock(&d->lock);
    if (d->ready) {
        sample = hall_sample(d);
        if (sample >= 0) {
            step = r800_detent_update(&d->state, sample);
            if (step) {
                input_report_rel(d->input, REL_WHEEL, step);
                input_sync(d->input);
            }
        }
    }
    mutex_unlock(&d->lock);
    return IRQ_HANDLED;
}

static void hall_regulator_put(void *data)
{
    regulator_put(data);
}

static void hall_regulator_disable(void *data)
{
    regulator_disable(data);
}

static int hall_sensor_probe(struct platform_device *pdev)
{
    static const char * const properties[] = {
        "hall_sensor,gpio_a", "hall_sensor,gpio_b", "hall_sensor,gpio_c"
    };
    struct device *dev = &pdev->dev;
    struct r800_detent *d;
    struct pinctrl *pins;
    struct pinctrl_state *usr;
    struct regulator *supply;
    const char *supply_name;
    int i, irq, ret, sample;

    if (!dev->of_node)
        return -ENODEV;
    d = devm_kzalloc(dev, sizeof(*d), GFP_KERNEL);
    if (!d)
        return -ENOMEM;
    mutex_init(&d->lock);
    platform_set_drvdata(pdev, d);

    /* Preserve historical DTS bindings; do not infer alternate pins or rails. */
    pins = devm_pinctrl_get(dev);
    if (IS_ERR(pins))
        return PTR_ERR(pins);
    usr = pinctrl_lookup_state(pins, "usr");
    if (IS_ERR(usr))
        return PTR_ERR(usr);
    ret = pinctrl_select_state(pins, usr);
    if (ret)
        return ret;
    ret = of_property_read_string(dev->of_node, "regulator_name", &supply_name);
    if (ret)
        return ret;
    /* Historical board supplies a global regulator name, not a phandle. */
    /* Do not silently substitute a dummy regulator. */
    supply = regulator_get_optional(NULL, supply_name);
    if (IS_ERR(supply))
        return PTR_ERR(supply);
    ret = devm_add_action_or_reset(dev, hall_regulator_put, supply);
    if (ret)
        return ret;
    ret = regulator_enable(supply);
    if (ret)
        return ret;
    ret = devm_add_action_or_reset(dev, hall_regulator_disable, supply);
    if (ret)
        return ret;

    for (i = 0; i < 3; i++) {
        d->gpio[i] = of_get_named_gpio(dev->of_node, properties[i], 0);
        if (d->gpio[i] < 0)
            return d->gpio[i];
        ret = devm_gpio_request_one(dev, d->gpio[i], GPIOF_IN, properties[i]);
        if (ret)
            return ret;
    }

    d->input = devm_input_allocate_device(dev);
    if (!d->input)
        return -ENOMEM;
    d->input->name = "tizen_detent";
    d->input->phys = "tizen_detent";
    d->input->id.bustype = BUS_VIRTUAL;
    d->input->id.vendor = 1;
    d->input->id.product = 1;
    d->input->id.version = 0x0100;
    input_set_capability(d->input, EV_REL, REL_WHEEL);
    ret = input_register_device(d->input);
    if (ret)
        return ret;

    /* All IRQ resources are registered after input and mutex initialization.
     * devres frees IRQs before input, GPIOs, regulator and driver state.
     */
    for (i = 0; i < 3; i++) {
        irq = gpio_to_irq(d->gpio[i]);
        if (irq < 0)
            return irq;
        ret = devm_request_threaded_irq(dev, irq, NULL,
            hall_sensor_detect_handler,
            IRQF_TRIGGER_RISING | IRQF_TRIGGER_FALLING | IRQF_ONESHOT,
            properties[i], d);
        if (ret)
            return ret;
    }
    mutex_lock(&d->lock);
    sample = hall_sample(d);
    if (sample >= 0) {
        r800_detent_reset(&d->state, sample);
        d->ready = true;
    }
    mutex_unlock(&d->lock);
    return sample < 0 ? sample : 0;
}

static int hall_sensor_remove(struct platform_device *pdev)
{
    struct r800_detent *d = platform_get_drvdata(pdev);
    mutex_lock(&d->lock);
    d->ready = false;
    mutex_unlock(&d->lock);
    return 0;
}

static const struct of_device_id hall_sensor_of_match[] = {
    { .compatible = "tizen_detent" },
    { }
};
MODULE_DEVICE_TABLE(of, hall_sensor_of_match);

static struct platform_driver hall_sensor_driver = {
    .probe = hall_sensor_probe,
    .remove = hall_sensor_remove,
    .driver = {
        .name = "tizen_detent",
        .of_match_table = hall_sensor_of_match,
    },
};
module_platform_driver(hall_sensor_driver);
MODULE_DESCRIPTION("Experimental GalWear R800 rotary input");
MODULE_LICENSE("GPL");
