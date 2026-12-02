INSERT INTO settings (key, value, note) VALUES
 ('feeds_source', 'https://github.com/bebbanburg/intel/releases/latest/download', 'signed bundle of every public feed, parsed and refreshed by bebbanburg/intel; "direct" fetches each source yourself. Feeds not in the bundle are always fetched directly'),
 ('feeds_source_key', 'ke3eUuJtphPXUWmc+MqL9rHYFdAcOxxwmaVSmbflNpY=', 'Ed25519 public key the feeds_source manifest must be signed with');
