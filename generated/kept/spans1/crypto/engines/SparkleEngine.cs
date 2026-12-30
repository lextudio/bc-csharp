using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Engines {
partial class SparkleEngine {
	private void ProcessBufferDecrypt(ReadOnlySpan<byte> buffer, Span<byte> output) {
		var buffer_ = buffer.ToArray();
		var output_ = output.ToArray();
		ProcessBufferDecrypt(buffer_, 0, output_, 0);
		output_.CopyTo(output);
	}
	private void ProcessBufferEncrypt(ReadOnlySpan<byte> buffer, Span<byte> output) {
		var buffer_ = buffer.ToArray();
		var output_ = output.ToArray();
		ProcessBufferEncrypt(buffer_, 0, output_, 0);
		output_.CopyTo(output);
	}
}
}
