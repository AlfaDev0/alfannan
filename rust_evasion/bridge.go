// Package rustevasion provides CGO bridge to Rust evasion functions
package rustevasion

/*
#cgo LDFLAGS: -L. -lrust_evasion -ldl
#include <stdlib.h>

extern unsigned char* rust_xor_encrypt(const unsigned char* data, int len, const unsigned char* key, int key_len);
extern unsigned char* rust_xor_decrypt(const unsigned char* data, int len, const unsigned char* key, int key_len);
extern int rust_syscall_stub(const char* name);
extern unsigned char* rust_polymorphic_generate(const unsigned char* shellcode, int len);
extern int rust_polymorphic_len(const unsigned char* shellcode, int len);
extern unsigned char* rust_shellcode_encode(const unsigned char* data, int len, const char* method);
extern void rust_free_ptr(unsigned char* ptr);
*/
import "C"

import (
	"unsafe"
)

func XOREncrypt(data []byte, key []byte) []byte {
	cData := (*C.uchar)(unsafe.Pointer(&data[0]))
	cKey := (*C.uchar)(unsafe.Pointer(&key[0]))
	result := C.rust_xor_encrypt(cData, C.int(len(data)), cKey, C.int(len(key)))
	if result == nil {
		return nil
	}
	defer C.rust_free_ptr(result)
	return C.GoBytes(unsafe.Pointer(result), C.int(len(data)))
}

func XORDecrypt(data []byte, key []byte) []byte {
	return XOREncrypt(data, key)
}

func GetSyscallNumber(name string) int {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))
	return int(C.rust_syscall_stub(cName))
}

func PolymorphicGenerate(shellcode []byte) []byte {
	cData := (*C.uchar)(unsafe.Pointer(&shellcode[0]))
	result := C.rust_polymorphic_generate(cData, C.int(len(shellcode)))
	if result == nil {
		return nil
	}
	totalLen := int(C.rust_polymorphic_len(cData, C.int(len(shellcode))))
	defer C.rust_free_ptr(result)
	return C.GoBytes(unsafe.Pointer(result), C.int(totalLen))
}

func ShellcodeEncode(data []byte, method string) []byte {
	cData := (*C.uchar)(unsafe.Pointer(&data[0]))
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))
	result := C.rust_shellcode_encode(cData, C.int(len(data)), cMethod)
	if result == nil {
		return nil
	}
	defer C.rust_free_ptr(result)
	return C.GoBytes(unsafe.Pointer(result), C.int(len(data)))
}
