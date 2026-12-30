using System;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Date;
namespace Org.BouncyCastle.Tls {
partial class DtlsRecordLayer {
	internal int Receive(Span<byte> buffer, int waitMillis, DtlsRecordCallback recordCallback) {
		var buffer_ = buffer.ToArray();
		var result_ = Receive(buffer_, 0, buffer.Length, waitMillis, recordCallback);
		buffer_.CopyTo(buffer);
		return result_;
	}
	private int ProcessRecord(int received, byte[] record, Span<byte> buffer, DtlsRecordCallback recordCallback) {
		var buffer_ = buffer.ToArray();
		var result_ = ProcessRecord(received, record, buffer_, 0, buffer.Length, recordCallback);
		buffer_.CopyTo(buffer);
		return result_;
	}
}
}
