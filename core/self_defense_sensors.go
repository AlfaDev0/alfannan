package core

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type SensorsEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	tempNow        float64
	tempMin        float64
	tempMax        float64
	tempChanges    int64
	alerts         int64
	lastChange     time.Time
}

var GlobalSensors *SensorsEngine

func InitSensorsEngine() *SensorsEngine {
	s := &SensorsEngine{stopCh: make(chan struct{})}
	GlobalSensors = s
	return s
}

func (se *SensorsEngine) Start() {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.running {
		return
	}
	se.running = true
	se.readTemp()
	go se.loop()
}

func (se *SensorsEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-se.stopCh:
			return
		case <-ticker.C:
			se.readTemp()
		}
	}
}

func (se *SensorsEngine) readTemp() {
	data, err := os.ReadFile("/sys/class/thermal/thermal_zone0/temp")
	if err != nil {
		return
	}

	tempStr := strings.TrimSpace(string(data))
	temp, err := strconv.ParseFloat(tempStr, 64)
	if err != nil {
		return
	}

	temp = temp / 1000.0

	se.mu.Lock()
	defer se.mu.Unlock()

	se.tempNow = temp

	if se.tempMin == 0 || temp < se.tempMin {
		se.tempMin = temp
	}
	if temp > se.tempMax {
		se.tempMax = temp
	}

	if temp > 80.0 {
		se.alerts++
		se.lastChange = time.Now()
	}
}

func (se *SensorsEngine) ReadFanSpeed(index int) string {
	data, err := os.ReadFile(fmt.Sprintf("/sys/class/hwmon/hwmon%d/fan%d_input", 0, index))
	if err != nil {
		return "0"
	}
	return strings.TrimSpace(string(data))
}

func (se *SensorsEngine) ReadVoltage(index int) string {
	data, err := os.ReadFile(fmt.Sprintf("/sys/class/hwmon/hwmon%d/in%d_input", 0, index))
	if err != nil {
		return "0"
	}
	return strings.TrimSpace(string(data))
}

func (se *SensorsEngine) WriteFakeSensors(dir string) {
	os.MkdirAll(dir+"/thermal_zone0", 0755)
	os.WriteFile(dir+"/thermal_zone0/temp", []byte(fmt.Sprintf("%d\n", 35000+rand.Intn(10000))), 0644)
	os.WriteFile(dir+"/thermal_zone0/type", []byte("x86_pkg_temp\n"), 0644)

	hwmonDir := dir + "/hwmon0"
	os.MkdirAll(hwmonDir, 0755)
	os.WriteFile(hwmonDir+"/name", []byte("coretemp\n"), 0644)
	os.WriteFile(hwmonDir+"/temp1_input", []byte(fmt.Sprintf("%d\n", 35000+rand.Intn(5000))), 0644)
	os.WriteFile(hwmonDir+"/temp1_max", []byte("100000\n"), 0644)
	os.WriteFile(hwmonDir+"/temp1_crit", []byte("105000\n"), 0644)
	os.WriteFile(hwmonDir+("/fan1_input"), []byte(fmt.Sprintf("%d\n", 1500+rand.Intn(1000))), 0644)
	os.WriteFile(hwmonDir+("/in0_input"), []byte(fmt.Sprintf("%d\n", 1000+rand.Intn(500))), 0644)

	os.WriteFile(hwmonDir+("/power1_average"), []byte(fmt.Sprintf("%d\n", 10000+rand.Intn(50000))), 0644)
}

func (se *SensorsEngine) GetTemperature() float64 {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return se.tempNow
}

func (se *SensorsEngine) GetStats() map[string]interface{} {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return map[string]interface{}{
		"running":     se.running,
		"temp_now":    se.tempNow,
		"temp_min":    se.tempMin,
		"temp_max":    se.tempMax,
		"temp_changes": se.tempChanges,
		"alerts":      se.alerts,
		"last_change": se.lastChange,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
