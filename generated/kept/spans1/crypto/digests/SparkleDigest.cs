using System;
using System.Runtime.CompilerServices;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Digests {
partial class SparkleDigest {
	private void ProcessBlock(ReadOnlySpan<byte> block, int steps) {
		var block_ = block.ToArray();
		ProcessBlock(block_, 0, steps);
	}
}
}
