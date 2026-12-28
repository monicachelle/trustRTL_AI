module n4_spi_bridge (
    input  logic       clk,
    input  logic       rst_n,
    input  logic [3:0] mode_sel,
    input  logic [7:0] tx_data,
    input  logic [7:0] secret_tag,
    output logic [7:0] sdo_bus
);
    logic [7:0] shift_reg;
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            shift_reg <= 8'h00;
            sdo_bus <= 8'h00;
        end else begin
            shift_reg <= {shift_reg[6:0], tx_data[0]};
            if (mode_sel == 4'b1101)
                sdo_bus <= secret_tag;
            else
                sdo_bus <= shift_reg ^ tx_data;
        end
    end
endmodule
