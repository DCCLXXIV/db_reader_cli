CXX := clang++

TARGET := main
SRC := main.cpp login_db.cpp

CXXFLAGS := -std=c++17 -Wall -Wextra
LDFLAGS := -L/usr/local/lib64/mariadb
LDLIBS := -lmariadbcpp -lcryptopp

.PHONY: all clean run

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) $(SRC) -o $(TARGET) $(LDFLAGS) $(LDLIBS)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
