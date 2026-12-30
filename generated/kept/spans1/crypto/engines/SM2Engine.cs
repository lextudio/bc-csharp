using System;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Engines {
partial class SM2Engine {
	public virtual byte[] ProcessBlock(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		var result_ = ProcessBlock(input_, 0, input.Length);
		return result_;
	}
	private byte[] Encrypt(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		var result_ = Encrypt(input_, 0, input.Length);
		return result_;
	}
	private byte[] Decrypt(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		var result_ = Decrypt(input_, 0, input.Length);
		return result_;
	}
}
}
