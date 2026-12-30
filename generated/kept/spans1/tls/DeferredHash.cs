using System;
using System.Collections.Generic;
using System.IO;
using Org.BouncyCastle.Tls.Crypto;
namespace Org.BouncyCastle.Tls {
partial class DeferredHash {
	public void Update(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		Update(input_, 0, input.Length);
	}
}
}
