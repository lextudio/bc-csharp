using System;
using System.IO;
namespace Org.BouncyCastle.Tls {
partial interface IDatagramReceiver {
	int Receive(Span<byte> buffer, int waitMillis) {
		var buffer_ = buffer.ToArray();
		var result_ = Receive(buffer_, 0, buffer.Length, waitMillis);
		buffer_.CopyTo(buffer);
		return result_;
	}
}
}
