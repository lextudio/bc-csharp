using System;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Parameters {
partial class ParametersWithSalt {
	public ParametersWithSalt(ICipherParameters parameters, ReadOnlySpan<byte> salt) : this(parameters, salt.ToArray()) { }
}
}
