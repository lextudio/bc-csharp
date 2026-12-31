using System.Collections.Generic;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.X509
{
    public abstract class X509ExtensionBase
        : IX509Extension
    {
        /// <summary>Return the extensions carried by this object, or null if there are none.</summary>
        protected abstract X509Extensions X509Extensions { get; }

        protected virtual ISet<string> GetExtensionOids(bool critical)
        {
            X509Extensions extensions = this.X509Extensions;
            if (extensions == null)
                return null;

            var set = new HashSet<string>();
            foreach (DerObjectIdentifier oid in extensions.ExtensionOids)
            {
                X509Extension ext = extensions.GetExtension(oid);
                if (ext.IsCritical == critical)
                {
                    set.Add(oid.Id);
                }
            }
            return set;
        }

        /// <summary>
        /// Get non critical extensions.
        /// </summary>
        /// <value>A set of non critical extension oids.</value>
        public virtual ISet<string> NonCriticalExtensionOids => GetExtensionOids(critical: false);

        /// <summary>
        /// Get any critical extensions.
        /// </summary>
        /// <value>A sorted list of critical entension.</value>
        public virtual ISet<string> CriticalExtensionOids => GetExtensionOids(critical: true);

        public virtual X509Extension GetExtension(DerObjectIdentifier oid) =>
            this.X509Extensions?.GetExtension(oid);

        public virtual Asn1Object GetExtensionParsedValue(DerObjectIdentifier oid) =>
            this.X509Extensions?.GetExtensionParsedValue(oid);

        public virtual Asn1OctetString GetExtensionValue(DerObjectIdentifier oid) =>
            this.X509Extensions?.GetExtensionValue(oid);
    }
}
