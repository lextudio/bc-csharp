using System;
using System.Collections.Generic;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;
namespace Org.BouncyCastle.Crypto.Digests {
partial class SkeinEngine {
	public void BlockUpdate(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		BlockUpdate(input_, 0, input.Length);
	}
}
}
namespace Org.BouncyCastle.Crypto.Digests {
partial class SkeinEngine {
partial class UBI {
	public void Update(ReadOnlySpan<byte> input, ulong[] output) {
		var input_ = input.ToArray();
		Update(input_, 0, input.Length, output);
	}
}
}
}
