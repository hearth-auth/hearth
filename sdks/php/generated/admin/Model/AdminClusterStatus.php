<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminClusterStatus implements AdditionalPropertiesInterface
{
    use AdditionalAndPatternProperties;
    /**
     * @var array
     */
    protected $initialized = [];
    public function isInitialized($property): bool
    {
        return array_key_exists($property, $this->initialized);
    }
    /**
     * `leader`, `follower`, `candidate`, `learner` or `unknown`
     *
     * @var string|null
     */
    protected $role;
    /**
     * @var int|null
     */
    protected $term;
    /**
     * @var int|null
     */
    protected $lastAppliedIndex;
    /**
     * @var list<AdminClusterStatusPeersItem>|null
     */
    protected $peers;
    /**
     * @var bool|null
     */
    protected $peersDrift;
    /**
     * @var list<string>|null
     */
    protected $configNotApplied;
    /**
     * @var string|null
     */
    protected $configDiffers;
    /**
     * @var list<string>|null
     */
    protected $settingsNotReady;
    /**
     * @var list<string>|null
     */
    protected $settingsDiffer;
    /**
     * `leader`, `follower`, `candidate`, `learner` or `unknown`
     *
     * @return string|null
     */
    public function getRole(): ?string
    {
        return $this->role;
    }
    /**
     * `leader`, `follower`, `candidate`, `learner` or `unknown`
     *
     * @param string|null $role
     *
     * @return self
     */
    public function setRole(?string $role): self
    {
        $this->initialized['role'] = true;
        $this->role = $role;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getTerm(): ?int
    {
        return $this->term;
    }
    /**
     * @param int|null $term
     *
     * @return self
     */
    public function setTerm(?int $term): self
    {
        $this->initialized['term'] = true;
        $this->term = $term;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getLastAppliedIndex(): ?int
    {
        return $this->lastAppliedIndex;
    }
    /**
     * @param int|null $lastAppliedIndex
     *
     * @return self
     */
    public function setLastAppliedIndex(?int $lastAppliedIndex): self
    {
        $this->initialized['lastAppliedIndex'] = true;
        $this->lastAppliedIndex = $lastAppliedIndex;
        return $this;
    }
    /**
     * @return list<AdminClusterStatusPeersItem>|null
     */
    public function getPeers(): ?array
    {
        return $this->peers;
    }
    /**
     * @param list<AdminClusterStatusPeersItem>|null $peers
     *
     * @return self
     */
    public function setPeers(?array $peers): self
    {
        $this->initialized['peers'] = true;
        $this->peers = $peers;
        return $this;
    }
    /**
     * @return bool|null
     */
    public function getPeersDrift(): ?bool
    {
        return $this->peersDrift;
    }
    /**
     * @param bool|null $peersDrift
     *
     * @return self
     */
    public function setPeersDrift(?bool $peersDrift): self
    {
        $this->initialized['peersDrift'] = true;
        $this->peersDrift = $peersDrift;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getConfigNotApplied(): ?array
    {
        return $this->configNotApplied;
    }
    /**
     * @param list<string>|null $configNotApplied
     *
     * @return self
     */
    public function setConfigNotApplied(?array $configNotApplied): self
    {
        $this->initialized['configNotApplied'] = true;
        $this->configNotApplied = $configNotApplied;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getConfigDiffers(): ?string
    {
        return $this->configDiffers;
    }
    /**
     * @param string|null $configDiffers
     *
     * @return self
     */
    public function setConfigDiffers(?string $configDiffers): self
    {
        $this->initialized['configDiffers'] = true;
        $this->configDiffers = $configDiffers;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getSettingsNotReady(): ?array
    {
        return $this->settingsNotReady;
    }
    /**
     * @param list<string>|null $settingsNotReady
     *
     * @return self
     */
    public function setSettingsNotReady(?array $settingsNotReady): self
    {
        $this->initialized['settingsNotReady'] = true;
        $this->settingsNotReady = $settingsNotReady;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getSettingsDiffer(): ?array
    {
        return $this->settingsDiffer;
    }
    /**
     * @param list<string>|null $settingsDiffer
     *
     * @return self
     */
    public function setSettingsDiffer(?array $settingsDiffer): self
    {
        $this->initialized['settingsDiffer'] = true;
        $this->settingsDiffer = $settingsDiffer;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['role' => ['role', 'getRole', 'setRole'], 'term' => ['term', 'getTerm', 'setTerm'], 'lastAppliedIndex' => ['last_applied_index', 'getLastAppliedIndex', 'setLastAppliedIndex'], 'peers' => ['peers', 'getPeers', 'setPeers'], 'peersDrift' => ['peers_drift', 'getPeersDrift', 'setPeersDrift'], 'configNotApplied' => ['config_not_applied', 'getConfigNotApplied', 'setConfigNotApplied'], 'configDiffers' => ['config_differs', 'getConfigDiffers', 'setConfigDiffers'], 'settingsNotReady' => ['settings_not_ready', 'getSettingsNotReady', 'setSettingsNotReady'], 'settingsDiffer' => ['settings_differ', 'getSettingsDiffer', 'setSettingsDiffer']];
    }
}