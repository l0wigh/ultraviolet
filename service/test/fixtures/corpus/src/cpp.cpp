// Source de cpp-x64 : classe de base abstraite + deux classes dérivées avec
// méthodes virtuelles. Compilé en -O0 -fno-inline, non strippé, pour garder
// les vtables (_ZTV*), la RTTI (_ZTI*/_ZTS*) et les appels virtuels via un
// pointeur de base dans run().
#include <cstdio>
#include <cstdlib>

class Shape {
public:
    virtual ~Shape() {}
    virtual double area() const = 0;      // pure virtuelle : Shape est abstraite
    virtual const char *name() const = 0;
    void describe() const { std::printf("%s: %.2f\n", name(), area()); }
};

class Circle : public Shape {
public:
    explicit Circle(double r) : r_(r) {}
    double area() const override { return 3.14159265 * r_ * r_; }
    const char *name() const override { return "circle"; }
private:
    double r_;
};

class Square : public Shape {
public:
    explicit Square(double s) : s_(s) {}
    double area() const override { return s_ * s_; }
    const char *name() const override { return "square"; }
private:
    double s_;
};

// Fabrique : le type concret dépend de l'argument, donc le compilateur ne
// peut pas dévirtualiser les appels faits ensuite via Shape*.
__attribute__((noinline)) Shape *make_shape(int kind, double v)
{
    if (kind % 2 == 0)
        return new Circle(v);
    return new Square(v);
}

__attribute__((noinline)) double run(Shape *s)
{
    s->describe();      // appel non virtuel qui appelle name()/area() virtuels
    return s->area();   // appel virtuel via pointeur de base
}

int main(int argc, char **argv)
{
    (void)argv;
    Shape *shapes[2] = { make_shape(argc, 2.0), make_shape(argc + 1, 3.0) };
    double total = 0;
    for (int i = 0; i < 2; i++) {
        total += run(shapes[i]);
        delete shapes[i];   // destructeur virtuel
    }
    std::printf("total = %.2f\n", total);
    return 0;
}
