using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using AdvSimd = System.Runtime.Intrinsics.Arm.AdvSimd;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes.Gcm;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Modes {
partial class GcmBlockCipher {
	private void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		DecryptBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
	private void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		EncryptBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
	private void ProcessPartial(Span<byte> partialBlock, Span<byte> output) {
		var partialBlock_ = partialBlock.ToArray();
		var output_ = output.ToArray();
		ProcessPartial(partialBlock_, 0, partialBlock.Length, output_, 0);
		partialBlock_.CopyTo(partialBlock);
		output_.CopyTo(output);
	}
}
}
