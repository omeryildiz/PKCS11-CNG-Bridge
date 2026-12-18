#include "pkcs11/backend.h"
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#ifdef _WIN32
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif
namespace {
struct Pin {
  std::string text;
  ~Pin() { volatile char* p = text.empty() ? nullptr : &text[0]; for (std::size_t i = 0; i < text.size(); ++i) p[i] = 0; }
};
void read_pin(Pin& pin) {
#ifdef _WIN32
  HANDLE input = GetStdHandle(STD_INPUT_HANDLE); DWORD mode = 0;
  const bool terminal = GetConsoleMode(input, &mode) != 0;
  if (terminal && !SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT)) throw std::runtime_error("cannot disable PIN echo");
#else
  termios mode{}; const bool terminal = isatty(STDIN_FILENO) != 0;
  if (terminal) {
    if (tcgetattr(STDIN_FILENO, &mode)) throw std::runtime_error("cannot read console mode");
    auto hidden = mode; hidden.c_lflag &= static_cast<tcflag_t>(~ECHO);
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden)) throw std::runtime_error("cannot disable PIN echo");
  }
#endif
  if (terminal) std::cerr << "Token PIN: ";
  std::getline(std::cin, pin.text);
#ifdef _WIN32
  if (terminal) SetConsoleMode(input, mode);
#else
  if (terminal) tcsetattr(STDIN_FILENO, TCSAFLUSH, &mode);
#endif
  if (terminal) std::cerr << '\n';
  if (!std::cin || pin.text.empty()) throw std::runtime_error("PIN required on standard input");
}
pkcs11::Bytes read(const char* path) {
  std::ifstream file(path, std::ios::binary);
  if (!file) throw std::runtime_error("cannot read digest file");
  pkcs11::Bytes result{std::istreambuf_iterator<char>(file), {}};
  if (result.size() > 64) throw std::runtime_error("expected a SHA-256/384/512 digest, not a message");
  return result;
}
void write(const char* path, const pkcs11::Bytes& bytes) {
  std::ofstream file(path, std::ios::binary);
  file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  if (!file) throw std::runtime_error("cannot write output file");
}
}
int main(int argc, char** argv) {
  try {
    if (argc < 4) throw std::invalid_argument("usage: bridge-cli list MODULE TOKEN | sign MODULE TOKEN ID|LABEL SHA256|SHA384|SHA512 PKCS1|PSS|ECDSA SALT DIGEST_FILE SIGNATURE_FILE | certificate MODULE TOKEN ID DER_FILE");
    pkcs11::Backend backend(argv[2], argv[3]);
    const std::string command(argv[1]);
    if (command == "list" && argc == 4) {
      for (const auto& k : backend.keys()) std::cout << pkcs11::hex(k.id) << '\t' << (k.type == CKK_RSA ? "RSA" : "ECDSA") << '\t' << k.bits << '\t' << k.label << '\n';
    } else if (command == "sign" && argc == 10) {
      // Anahtar hex CKA_ID ya da benzersiz CKA_LABEL ile verilebilir.
      const auto key = backend.open(argv[4]);
      const auto hash = read(argv[8]);
      std::size_t end = 0; const auto salt = std::stoul(argv[7], &end);
      if (end != std::string(argv[7]).size() || salt > std::numeric_limits<unsigned>::max()) throw std::invalid_argument("invalid salt length");
      Pin pin; read_pin(pin); backend.login(pin.text);
      const std::string padding = std::string(argv[6]) == "ECDSA" ? "" : argv[6];
      write(argv[9], backend.sign(key, argv[5], padding, static_cast<unsigned>(salt), hash));
    } else if (command == "certificate" && argc == 6) {
      write(argv[5], backend.certificate(pkcs11::unhex(argv[4])));
    } else throw std::invalid_argument("invalid command or argument count");
    return 0;
  } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
