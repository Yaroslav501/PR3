# Компилятор и флаги
CXX       = g++
CXXFLAGS  = -std=c++17 -g -Wall -Wextra -pthread \
            -Iinclude \
            -Ithird_party/json/include

# Директории
SRCDIR    = src
INCDIR    = include
OBJDIR    = obj

# Исходники
COMMON_SRCS = $(wildcard $(SRCDIR)/*.cpp)
PARSER_SRCS = $(wildcard $(SRCDIR)/parsers/*.cpp)

ALL_SRCS    = $(COMMON_SRCS) $(PARSER_SRCS)

# Объектные файлы (сохраняют структуру каталогов)
COMMON_OBJS = $(COMMON_SRCS:$(SRCDIR)/%.cpp=$(OBJDIR)/%.o)
PARSER_OBJS = $(PARSER_SRCS:$(SRCDIR)/%.cpp=$(OBJDIR)/%.o)

ALL_OBJS    = $(COMMON_OBJS) $(PARSER_OBJS)

# Исполняемый файл
TARGET      = siem-agent

# VPATH — где искать исходники
VPATH = $(SRCDIR):$(SRCDIR)/parsers

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(ALL_OBJS)
	$(CXX) $^ -o $@

# Правило компиляции с автоматическим созданием подкаталогов
$(OBJDIR)/%.o: %.cpp | $(OBJDIR)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# Создание корневой директории объектов
$(OBJDIR):
	mkdir -p $(OBJDIR)

clean:
	rm -rf $(OBJDIR) $(TARGET)
