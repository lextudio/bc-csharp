using System;
using System.Text;
using NUnit.Framework;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Tests
{
    /// <summary>A signer that is not told which digest to use takes the one that belongs to the parameters.</summary>
    [TestFixture]
    public class HashSlhDsaDigestTest
    {
        private static readonly object[] Pairs =
        {
            new[] { SlhDsaParameters.slh_dsa_sha2_128f, SlhDsaParameters.slh_dsa_sha2_128f_with_sha256 },
            new[] { SlhDsaParameters.slh_dsa_sha2_192f, SlhDsaParameters.slh_dsa_sha2_192f_with_sha512 },
            new[] { SlhDsaParameters.slh_dsa_shake_128f, SlhDsaParameters.slh_dsa_shake_128f_with_shake128 },
            new[] { SlhDsaParameters.slh_dsa_shake_256f, SlhDsaParameters.slh_dsa_shake_256f_with_shake256 },
        };

        [TestCaseSource(nameof(Pairs))]
        public void DigestOfPureParameters(SlhDsaParameters pure, SlhDsaParameters preHash)
        {
            var generator = new SlhDsaKeyPairGenerator();
            generator.Init(new SlhDsaKeyGenerationParameters(new SecureRandom(), pure));
            var pair = generator.GenerateKeyPair();
            byte[] message = Encoding.ASCII.GetBytes("message");

            var signer = new HashSlhDsaSigner();
            signer.Init(true, pair.Private);
            signer.BlockUpdate(message.AsSpan());
            byte[] signature = signer.GenerateSignature();

            var verifier = new HashSlhDsaSigner();
            verifier.Init(false, SlhDsaPublicKeyParameters.FromEncoding(preHash, ((SlhDsaPublicKeyParameters)pair.Public).GetEncoded()));
            verifier.BlockUpdate(message, 0, message.Length);
            Assert.IsTrue(verifier.VerifySignature(signature));
        }
    }
}
