package platform

import (
	"encoding/json/v2"
	"errors"
	"os"

	"github.com/https-cert/deploy/native/internal/agent"
)

const journalFile = "deployments.dat"
const journalLimit = 16 << 20

// journalDocument 独立版本保护跨账号的所有未完成操作，禁止静默丢弃未来字段。
type journalDocument struct {
	Version           uint32 // Version 是整机记录的格式版本。
	agent.JournalData        // JournalData 同时保护跨账号的保留项及未完成的换证操作。
}

// readJournal 只允许首次使用时返回空清单，禁止把损坏的记录视作没有待恢复操作。
func (s configStore) readJournal() (agent.JournalData, error) {
	dir, err := os.OpenRoot(s.dir)
	if err != nil {
		return agent.JournalData{}, err
	}
	defer dir.Close()
	data, err := readCipher(dir, journalFile, journalLimit)
	if err != nil || data == nil {
		return agent.JournalData{}, err
	}
	raw, err := s.protect(data, false)
	if err != nil {
		return agent.JournalData{}, errors.New("无法解密整机恢复记录")
	}
	defer clear(raw)
	var doc journalDocument
	if json.Unmarshal(raw, &doc, json.RejectUnknownMembers(true)) != nil || doc.Operations == nil || doc.Version != agent.JournalVersion {
		return agent.JournalData{}, errors.New("整机恢复记录已损坏或版本不兼容，原文件已保留")
	}
	return doc.JournalData, nil
}

// writeJournal 整机锁定期间原子落盘，达到上限后拒绝新操作，绝不淘汰尚在核验的记录。
func (s configStore) writeJournal(journal agent.JournalData) error {
	raw, err := json.Marshal(journalDocument{Version: agent.JournalVersion, JournalData: journal})
	if err != nil {
		return err
	}
	defer clear(raw)
	data, err := s.protect(raw, true)
	if err != nil {
		return errors.New("无法保护整机恢复记录")
	}
	if len(data) == 0 || len(data) > journalLimit {
		return errors.New("整机恢复记录大小异常，请检查未完成的任务")
	}
	dir, err := os.OpenRoot(s.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return replaceData(dir, journalFile, data)
}
