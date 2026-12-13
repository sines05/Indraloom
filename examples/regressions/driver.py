def total_price(price, discount_pct, shipping):
    discounted = price * (100 - discount_pct) / 100
    return max(0, discounted + shipping)


def property(data):
    return total_price(data["price"], data["discount_pct"], data["shipping"]) >= 0
