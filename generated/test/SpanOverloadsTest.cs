using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using NUnit.Framework;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Crypto.Tests
{
    /// <summary>
    /// The methods with arrays come from the Java library and many of those with spans from the C# library, so
    /// this asks every digest, MAC and cipher for both and compares.
    /// </summary>
    [TestFixture]
    public class SpanOverloadsTest
    {
        private static readonly int[] Lengths = { 0, 1, 15, 16, 17, 31, 32, 33, 48, 64, 100, 128, 200, 256, 257, 600 };
        private static readonly int[] Pieces = { 1000, 5, 16, 40 };

        private static readonly Type[] Kinds = { typeof(IDigest), typeof(IMac), typeof(IAeadCipher), typeof(IBlockCipher), typeof(IStreamCipher) };

        private static IEnumerable<Type> Types() => typeof(IDigest).Assembly.GetExportedTypes()
            .Where(t => !t.IsAbstract && Kinds.Any(k => k.IsAssignableFrom(t)) && Instances(t).Any(make => Works(() => make())))
            .OrderBy(t => t.FullName, StringComparer.Ordinal);

        [TestCaseSource(nameof(Types))]
        public void SameResult(Type type)
        {
            var made = Instances(type).Where(make => Works(() => make())).ToList();
            foreach (var make in made)
            {
                foreach (var key in make() is IDigest ? new Func<ICipherParameters>[] { () => null } : Keys().Where(k => Works(() => Init(make(), true, k()))))
                foreach (int length in make() is IBlockCipher ? new[] { 160 } : Lengths)
                foreach (int piece in make() is IBlockCipher ? new[] { 1000 } : Pieces)
                foreach (bool encrypt in new[] { true, false })
                {
                    Assert.AreEqual(Run(make, key, encrypt, length, piece, false), Run(make, key, encrypt, length, piece, true),
                        $"{type.Name}, {length} bytes in pieces of {piece}, encrypt: {encrypt}");
                }
            }
        }

        private static byte[] Bytes(int n, int start) => Enumerable.Range(start, n).Select(i => (byte)(i * 7 + 1)).ToArray();

        private static bool Works(Action action)
        {
            try { action(); return true; } catch (Exception) { return false; }
        }

        private static IEnumerable<Func<object>> Instances(Type type)
        {
            var blocks = new Func<IBlockCipher>[] { () => new AesEngine(), () => new DesEngine(), () => new Gost28147Engine(),
                () => new Dstu7624Engine(128), () => new Dstu7624Engine(256), () => new ThreefishEngine(256) };
            foreach (var constructor in type.GetConstructors().Where(c => c.GetParameters().Length <= 3))
            {
                var types = constructor.GetParameters().Select(p => p.ParameterType).ToArray();
                foreach (var block in types.Contains(typeof(IBlockCipher)) || types.Contains(typeof(IBlockCipherMode)) ? blocks : blocks.Take(1))
                foreach (int number in types.Contains(typeof(int)) ? new[] { 128, 64, 256, 8, 16, 32, 4 } : new[] { 0 })
                {
                    if (types.All(t => Argument(t, block, number) != null))
                        yield return () => constructor.Invoke(types.Select(t => Argument(t, block, number)).ToArray());
                }
            }
        }

        private static object Argument(Type type, Func<IBlockCipher> block, int number)
        {
            if (type == typeof(IBlockCipher)) return block();
            if (type == typeof(IBlockCipherMode)) return new CbcBlockCipher(block());
            if (type == typeof(GcmBlockCipher) || type == typeof(IGcmModeCipher)) return new GcmBlockCipher(new AesEngine());
            if (type == typeof(IDigest)) return new Sha256Digest();
            if (type == typeof(int)) return number;
            if (type == typeof(bool)) return true;
            return type == typeof(byte[]) ? Bytes(8, 3) : null;
        }

        private static IEnumerable<Func<ICipherParameters>> Keys()
        {
            foreach (int size in new[] { 8, 16, 24, 32 })
            {
                yield return () => new KeyParameter(Bytes(size, 2));
                foreach (int iv in new[] { 8, 12, 13, 16, 32 })
                    yield return () => new ParametersWithIV(new KeyParameter(Bytes(size, 2)), Bytes(iv, 5));
                foreach (int nonce in new[] { 12, 16 })
                    yield return () => new AeadParameters(new KeyParameter(Bytes(size, 2)), 64, Bytes(nonce, 5), Bytes(19, 0));
            }
        }

        private static void Init(object x, bool encrypt, ICipherParameters key)
        {
            switch (x)
            {
            case IMac mac: mac.Init(key); break;
            case IAeadCipher aead: aead.Init(encrypt, key); break;
            case IBlockCipher block: block.Init(encrypt, key); break;
            case IStreamCipher stream: stream.Init(encrypt, key); break;
            }
        }

        private static string Run(Func<object> make, Func<ICipherParameters> key, bool encrypt, int length, int piece, bool span)
        {
            try
            {
                byte[] input = Bytes(length, 9);
                if (!encrypt && make() is IAeadCipher first)
                {
                    var sealed_ = new byte[length + 300];
                    first.Init(true, key());
                    int n = Process(first, input, sealed_, length + 1, false);
                    input = sealed_.AsSpan(0, n).ToArray();
                }
                object x = make();
                Init(x, encrypt, key());
                // A second time without Init shows what the first one leaves behind. AEAD ciphers want a new nonce for that.
                string result = "";
                for (int i = 0; i < (x is IAeadCipher ? 1 : 2); i++)
                {
                    var output = new byte[length + 300];
                    int n = Process(x, input, output, piece, span);
                    result += n + ":" + Convert.ToHexString(output) + (x is IAeadCipher aead ? Convert.ToHexString(aead.GetMac()) : "") + " ";
                }
                return result;
            }
            catch (Exception e)
            {
                return e.GetType().Name;
            }
        }

        private static int Process(object x, byte[] input, byte[] output, int piece, bool span)
        {
            int n = 0;
            if (x is IBlockCipher block)
            {
                int size = block.GetBlockSize();
                for (int i = 0; size > 0 && i + size <= input.Length; i += size)
                    n += span ? block.ProcessBlock(input.AsSpan(i), output.AsSpan(n)) : block.ProcessBlock(input, i, output, n);
                return n;
            }
            if (x is IAeadCipher ad)
            {
                if (span) ad.ProcessAadBytes(Bytes(23, 0).AsSpan()); else ad.ProcessAadBytes(Bytes(23, 0), 0, 23);
            }
            for (int i = 0; i < input.Length; i += piece)
            {
                int count = System.Math.Min(piece, input.Length - i);
                var part = input.AsSpan(i, count);
                switch (x)
                {
                case IDigest digest: if (span) digest.BlockUpdate(part); else digest.BlockUpdate(input, i, count); break;
                case IMac mac: if (span) mac.BlockUpdate(part); else mac.BlockUpdate(input, i, count); break;
                case IAeadCipher aead: n += span ? aead.ProcessBytes(part, output.AsSpan(n)) : aead.ProcessBytes(input, i, count, output, n); break;
                case IStreamCipher stream:
                    if (span) stream.ProcessBytes(part, output.AsSpan(i)); else stream.ProcessBytes(input, i, count, output, i);
                    n += count;
                    break;
                }
            }
            switch (x)
            {
            case IDigest digest: return span ? digest.DoFinal(output.AsSpan()) : digest.DoFinal(output, 0);
            case IMac mac: return span ? mac.DoFinal(output.AsSpan()) : mac.DoFinal(output, 0);
            case IAeadCipher aead: return n + (span ? aead.DoFinal(output.AsSpan(n)) : aead.DoFinal(output, n));
            default: return n;
            }
        }
    }
}
