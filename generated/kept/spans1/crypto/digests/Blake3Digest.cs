using System;
using System.Collections.Generic;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Digests {
partial class Blake3Digest {
	private void InitM(ReadOnlySpan<byte> block) {
		var block_ = block.ToArray();
		InitM(block_, 0);
	}
}
}
