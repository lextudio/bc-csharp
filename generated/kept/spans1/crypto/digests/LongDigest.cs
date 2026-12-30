using System;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Digests {
partial class LongDigest {
	internal void ProcessWord(ReadOnlySpan<byte> word) {
		var word_ = word.ToArray();
		ProcessWord(word_, 0);
	}
}
}
