using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Digests {
partial class KeccakDigest {
	private void KeccakAbsorb(ReadOnlySpan<byte> data) {
		var data_ = data.ToArray();
		KeccakAbsorb(data_, 0);
	}
}
}
