using System;
using System.IO;
namespace Org.BouncyCastle.Tls {
partial interface DatagramSender {
	void Send(ReadOnlySpan<byte> buffer) {
		var buffer_ = buffer.ToArray();
		Send(buffer_, 0, buffer.Length);
	}
}
}
