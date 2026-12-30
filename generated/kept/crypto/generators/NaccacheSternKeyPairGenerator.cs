using System.Collections.Generic;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class NaccacheSternKeyPairGenerator
    {

        /**
         * Generates a permuted ArrayList from the original one. The original List
         * is not modified
         *
         * @param arr
         *            the ArrayList to be permuted
         * @param rand
         *            the source of Randomness for permutation
         * @return a new IList with the permuted elements.
         */
        private static IList<T> PermuteList<T>(IList<T> arr, SecureRandom rand)
        {
            // TODO Create a utility method for generating permutation of first 'n' integers

            var retval = new List<T>(arr.Count);

            foreach (var element in arr)
            {
                int index = rand.Next(retval.Count + 1);
                retval.Insert(index, element);
            }

            return retval;
        }
    }
}
