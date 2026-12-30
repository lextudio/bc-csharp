using System;
using System.IO;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities.IO;
namespace Org.BouncyCastle.Bcpg {
partial class BcpgOutputStream {
	public void Write(ReadOnlySpan<byte> buffer) {
		var buffer_ = buffer.ToArray();
		Write(buffer_, 0, buffer.Length);
	}
}
}
