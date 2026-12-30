using System;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
namespace Org.BouncyCastle.Crypto.Macs {
partial class Dstu7564Mac {
	public void BlockUpdate(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		BlockUpdate(input_, 0, input.Length);
	}
}
}
