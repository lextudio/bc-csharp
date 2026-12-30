using System;
using System.IO;
using Org.BouncyCastle.Crypto.Modes.Gcm;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;
namespace Org.BouncyCastle.Crypto.Modes {
partial class GcmSivBlockCipher {
	public virtual int DoFinal(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = DoFinal(output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}
namespace Org.BouncyCastle.Crypto.Modes {
partial class GcmSivBlockCipher {
partial class GcmSivHasher {
	internal void UpdateHash(ReadOnlySpan<byte> buffer) {
		var buffer_ = buffer.ToArray();
		UpdateHash(buffer_, 0, buffer.Length);
	}
}
}
}
