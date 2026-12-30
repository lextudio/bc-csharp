using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class HssPrivateKeyParameters
    {
        partial class Hierarchy
        {
            internal static Hierarchy Copy(IList<LmsPrivateKeyParameters> keys, IList<LmsSignature> sig)
            {
                var keysCopy = new LmsPrivateKeyParameters[keys.Count];
                keys.CopyTo(keysCopy, 0);

                var sigCopy = new LmsSignature[sig.Count];
                sig.CopyTo(sigCopy, 0);

                return new Hierarchy(keysCopy, sigCopy);
            }
        }

        private Hierarchy CurrentHierarchy => Volatile.Read(ref hierarchy);

        /// <summary>Gets the level.</summary>
        public int Level => l;

        /// <summary>Replace the keys and signatures of the hierarchy.</summary>
        /// <param name="newKeys">The new keys.</param>
        /// <param name="newSig">The new signatures.</param>
        // TODO[api] Remove. Nothing calls this: the hierarchy is replaced by the methods that build it, which
        // hold the monitor across the read and the write and take ownership of what they built. Sealing the
        // class (see above) removes it in any case.
        protected void UpdateHierarchy(IList<LmsPrivateKeyParameters> newKeys, IList<LmsSignature> newSig)
        {
            lock (this)
            {
                Volatile.Write(ref hierarchy, Hierarchy.Copy(newKeys, newSig));
            }
        }

        internal LmsPrivateKeyParameters GetKey(int index) => CurrentHierarchy.GetKey(index);
    }
}
