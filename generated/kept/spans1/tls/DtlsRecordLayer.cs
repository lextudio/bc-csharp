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
	private int ProcessRecord(int received, byte[] record, Span<byte> buffer, IDtlsRecordCallback recordCallback) {
		var buffer_ = buffer.ToArray();
		var result_ = ProcessRecord(received, record, buffer_, 0, buffer.Length, recordCallback);
		buffer_.CopyTo(buffer);
		return result_;
	}
}
}
