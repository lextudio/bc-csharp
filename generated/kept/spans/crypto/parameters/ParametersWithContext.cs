using System;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Parameters {
partial class ParametersWithContext {
	public ParametersWithContext(ICipherParameters parameters, ReadOnlySpan<byte> context) : this(parameters, context.ToArray()) { }
}
}
