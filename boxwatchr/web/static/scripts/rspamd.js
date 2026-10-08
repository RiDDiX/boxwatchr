(function () {
    "use strict";
    var product = document.getElementById("av_icap_product");
    var scheme = document.getElementById("av_icap_scheme");
    if (!product || !scheme) return;
    product.addEventListener("change", function () {
        var preset = product.options[product.selectedIndex].dataset.scheme;
        if (preset) scheme.value = preset;
    });
}());
